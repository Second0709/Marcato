package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var keyRe = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)

func newSIPService(t *testing.T) (*service, *fakeARI, *ariSIPCreds) {
	t.Helper()
	s, f := newTestService(t)
	p := newARISIPCreds(s.ari)
	s.sip = p
	return s, f, p
}

// loginAPI hace POST /sessions y devuelve el código, el token y la clave SIP de la respuesta.
func loginAPI(t *testing.T, url, agent, pw string) (code int, token, sipKey string, raw string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"agent": agent, "password": pw})
	resp, err := http.Post(url+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	var out struct {
		Token string `json:"token"`
		SIP   *struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"sip"`
	}
	_ = json.Unmarshal(buf.Bytes(), &out)
	if out.SIP != nil {
		sipKey = out.SIP.Password
	}
	return resp.StatusCode, out.Token, sipKey, buf.String()
}

func TestProvisionCreaLosTresObjetosEnOrdenYDevuelveLaClave(t *testing.T) {
	_, f, p := newSIPService(t)
	key, err := p.Provision(context.Background(), "1001")
	if err != nil {
		t.Fatal(err)
	}
	if !keyRe.MatchString(key) {
		t.Fatalf("la clave debe tener 32 caracteres alfanuméricos: %q", key)
	}
	if got := strings.Join(f.puts(), ","); got != "auth/1001,aor/1001,endpoint/1001" {
		t.Fatalf("orden de creación: %s", got)
	}
	if f.cfgValue("auth/1001", "password") != key || f.cfgValue("auth/1001", "username") != "1001" ||
		f.cfgValue("auth/1001", "auth_type") != "userpass" {
		t.Fatal("el auth no quedó como se esperaba")
	}
	for attr, want := range map[string]string{
		"context": "marcato-agents", "auth": "1001", "aors": "1001", "bundle": "yes",
		"media_encryption": "dtls", "rtcp_mux": "yes", "use_avpf": "yes",
	} {
		if got := f.cfgValue("endpoint/1001", attr); got != want {
			t.Errorf("endpoint %s = %q, esperaba %q", attr, got, want)
		}
	}
	if f.cfgValue("aor/1001", "max_contacts") != "1" || f.cfgValue("aor/1001", "remove_existing") != "yes" {
		t.Fatal("el aor no quedó como se esperaba")
	}
}

func TestProvisionYaExistenteSoloRotaLaClave(t *testing.T) {
	_, f, p := newSIPService(t)
	ctx := context.Background()
	k1, _ := p.Provision(ctx, "1001")
	f.puts()
	k2, err := p.Provision(ctx, "1001")
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatal("cada inicio de sesión debe rotar la clave")
	}
	if got := strings.Join(f.puts(), ","); got != "auth/1001" {
		t.Fatalf("al rotar solo debe tocarse el auth: %s", got)
	}
	if f.cfgValue("auth/1001", "password") != k2 {
		t.Fatal("la clave vigente debe ser la última")
	}
}

func TestInvalidateRotaAUnaClaveDesconocida(t *testing.T) {
	_, f, p := newSIPService(t)
	ctx := context.Background()
	k1, _ := p.Provision(ctx, "1001")
	if err := p.Invalidate(ctx, "1001"); err != nil {
		t.Fatal(err)
	}
	now := f.cfgValue("auth/1001", "password")
	if now == k1 || !keyRe.MatchString(now) {
		t.Fatalf("la clave debía cambiar a otra aleatoria (igual=%v)", now == k1)
	}
}

func TestInvalidateSinEndpointNoCreaNada(t *testing.T) {
	_, f, p := newSIPService(t)
	if err := p.Invalidate(context.Background(), "1009"); err != nil {
		t.Fatal(err)
	}
	if got := f.puts(); len(got) != 0 {
		t.Fatalf("no debía crear nada: %v", got)
	}
}

func TestFalloDeARIAlRotarNoFiltraLaClave(t *testing.T) {
	_, f, p := newSIPService(t)
	f.mu.Lock()
	f.failPut = "auth/"
	f.mu.Unlock()
	key, err := p.Provision(context.Background(), "1001")
	if err == nil || key != "" {
		t.Fatalf("debía fallar sin devolver clave: key=%q err=%v", key, err)
	}
	f.mu.Lock()
	sent := f.lastPutPass
	f.mu.Unlock()
	if sent == "" {
		t.Fatal("la prueba no capturó la clave enviada")
	}
	if strings.Contains(err.Error(), sent) {
		t.Fatal("el error no debe contener la clave")
	}
}

func TestLoginDevuelveLaClaveSIPYLaRotaEnCadaInicio(t *testing.T) {
	s, f, _ := newSIPService(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()

	c1, _, k1, raw := loginAPI(t, srv.URL, "1001", "clave-de-1001")
	if c1 != http.StatusCreated || !keyRe.MatchString(k1) {
		t.Fatalf("login 1: %d %s", c1, raw)
	}
	if f.cfgValue("auth/1001", "password") != k1 {
		t.Fatal("la clave devuelta debe ser la vigente en Asterisk")
	}
	c2, _, k2, _ := loginAPI(t, srv.URL, "1001", "clave-de-1001")
	if c2 != http.StatusCreated || k2 == k1 {
		t.Fatalf("el segundo login debe rotar: %d igual=%v", c2, k1 == k2)
	}
	if f.cfgValue("auth/1001", "password") != k2 {
		t.Fatal("la clave anterior debe dejar de ser la vigente")
	}
}

func TestLoginSinSIPDinamicoNoDevuelveClaveNiTocaAsterisk(t *testing.T) {
	s, f := newTestService(t) // s.sip == nil
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	c, _, k, raw := loginAPI(t, srv.URL, "1001", "clave-de-1001")
	if c != http.StatusCreated || k != "" || strings.Contains(raw, `"sip"`) {
		t.Fatalf("sin SIP dinámico no debe haber clave: %d %s", c, raw)
	}
	if got := f.puts(); len(got) != 0 {
		t.Fatalf("no debía tocar la configuración de Asterisk: %v", got)
	}
}

func TestLoginSiFallaLaCredencialSIPDa503SinSesionNiClave(t *testing.T) {
	s, f, _ := newSIPService(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	f.mu.Lock()
	f.failPut = "auth/"
	f.mu.Unlock()
	c, tok, k, raw := loginAPI(t, srv.URL, "1001", "clave-de-1001")
	if c != http.StatusServiceUnavailable || tok != "" || k != "" {
		t.Fatalf("esperaba 503 sin token ni clave: %d %s", c, raw)
	}
	f.mu.Lock()
	sent := f.lastPutPass
	f.mu.Unlock()
	if sent != "" && strings.Contains(raw, sent) {
		t.Fatal("la respuesta no debe contener la clave")
	}
	if sessionOf(s, "1001") != nil {
		t.Fatal("no debía crearse sesión")
	}
}

// Rotar la clave al volver a iniciar sesión corta lo que el agente tuviera abierto.
func TestNuevoLoginCortaLaLlamadaDelAnteriorYConservaLaClaveNueva(t *testing.T) {
	fastSweep(t)
	s, f, p := newSIPService(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	if _, err := p.Provision(context.Background(), "1001"); err != nil {
		t.Fatal(err)
	}
	c := loginStamped(t, s, f, "1001", "clave-de-1001")
	enLlamada(t, s, f, "1001")
	f.addChannel("otro", "PJSIP/1002-00000000", "")
	drain(t, c)

	code, tok, key, raw := loginAPI(t, srv.URL, "1001", "clave-de-1001")
	if code != http.StatusCreated {
		t.Fatalf("login: %d %s", code, raw)
	}
	if got := f.alive(); len(got) != 1 || got[0] != "otro" {
		t.Fatalf("la llamada y el canal del agente debían cortarse: %v", got)
	}
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("el estado anterior del agente debía desaparecer")
	}
	sess := sessionOf(s, "1001")
	if sess == nil || sess.token != tok {
		t.Fatal("debía quedar la sesión nueva")
	}
	if f.cfgValue("auth/1001", "password") != key {
		t.Fatal("la revocación por nuevo login NO debe invalidar la clave recién entregada")
	}
	sameTypes(t, drain(t, c), "agent.state_changed", "session.expired")
}

// Dos inicios de sesión simultáneos del mismo agente: la clave vigente debe ser la de la sesión que sobrevive.
func TestLoginsSimultaneosDejanSesionYClaveCoherentes(t *testing.T) {
	fastSweep(t)
	s, f, _ := newSIPService(t)
	f.mu.Lock()
	f.jitter = true
	f.mu.Unlock()
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()

	for round := 0; round < 12; round++ {
		type res struct{ tok, key string }
		var mu sync.Mutex
		var all []res
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, tok, key, _ := loginAPI(t, srv.URL, "1001", "clave-de-1001")
				if code == http.StatusCreated {
					mu.Lock()
					all = append(all, res{tok, key})
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		sess := sessionOf(s, "1001")
		if sess == nil {
			t.Fatalf("ronda %d: no quedó ninguna sesión", round)
		}
		found := false
		for _, r := range all {
			if r.tok == sess.token {
				found = true
				if got := f.cfgValue("auth/1001", "password"); got != r.key {
					t.Fatalf("ronda %d: la sesión que sobrevive tiene una clave que ya no es la vigente", round)
				}
			}
		}
		if !found {
			t.Fatalf("ronda %d: la sesión superviviente no corresponde a ninguna respuesta", round)
		}
	}
}

func TestCambioDeClaveDeMarcatoInvalidaTambienLaClaveSIP(t *testing.T) {
	fastSweep(t)
	s, f, st := newTestServiceWithStore(t)
	p := newARISIPCreds(s.ari)
	s.sip = p
	ctx := context.Background()
	k, _ := p.Provision(ctx, "1001")
	loginStamped(t, s, f, "1001", "clave-de-1001")
	h, _ := hashPassword("clave-nueva")
	_ = st.SetPassword(ctx, "1001", h)

	s.checkCredentials(ctx)

	now := f.cfgValue("auth/1001", "password")
	if now == k || !keyRe.MatchString(now) {
		t.Fatalf("la clave SIP debía invalidarse (cambió=%v)", now != k)
	}
	if f.cfgValue("endpoint/1001", "context") != "marcato-agents" {
		t.Fatal("el endpoint debe seguir existiendo")
	}
}

func TestRevocacionConHuellaCaducadaNoInvalidaLaClaveNueva(t *testing.T) {
	fastSweep(t)
	s, f, _ := newSIPService(t)
	ctx := context.Background()
	loginStamped(t, s, f, "1001", "clave-de-1001")
	old := sessionOf(s, "1001").stamp
	// El agente vuelve a entrar: clave SIP nueva y sesión nueva con otra huella.
	k, _ := s.sip.Provision(ctx, "1001")
	ok, stamp, _ := s.checkPasswordStamp(ctx, "1001", "clave-de-1001")
	if !ok {
		t.Fatal("login")
	}
	tok, _, _ := s.newSessionFrom("1001", "")
	s.setSessionStamp(tok, stamp+"x") // huella distinta de la que midió la comprobación
	if s.revoke("1001", old, revokeCredentialsChanged) {
		t.Fatal("no debe actuar con una huella que ya no es la de la sesión")
	}
	if f.cfgValue("auth/1001", "password") != k {
		t.Fatal("la clave nueva no debe invalidarse")
	}
}
