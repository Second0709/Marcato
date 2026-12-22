package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const userUsage = `Uso:
  marcato user add <id> [--name "Nombre"] [--role agent|supervisor|admin] --password-stdin
  marcato user passwd <id> --password-stdin
  marcato user disable <id>
  marcato user enable <id>
  marcato user role <id> agent|supervisor|admin

La clave se lee de la entrada estándar (una línea) y nunca como argumento, para que no
quede en el historial ni en la lista de procesos. Ejemplo seguro:
  read -rs -p "Clave: " PW; echo; printf %s "$PW" | marcato user add 1001 --password-stdin; unset PW
Necesita MARCATO_DATABASE_URL (y PGPASSWORD si la base pide clave).
`

// runUserCommand administra usuarios desde la línea de comandos. Devuelve el código de salida.
func runUserCommand(args []string, stdin *os.File, out, errOut io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(errOut, "marcato: "+format+"\n", a...)
		return 1
	}
	if len(args) < 2 {
		io.WriteString(errOut, userUsage)
		return 2
	}
	action, id := args[0], args[1]
	if !agentIDRe.MatchString(id) {
		return fail("el id debe ser alfanumérico (letras, dígitos, _ o -), de 1 a 32 caracteres")
	}

	fs := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	fs.SetOutput(errOut)
	name := fs.String("name", "", "nombre para mostrar")
	role := fs.String("role", "agent", "agent, supervisor o admin")
	pwStdin := fs.Bool("password-stdin", false, "leer la clave de la entrada estándar")
	if err := fs.Parse(args[2:]); err != nil {
		return 2
	}

	if action == "role" && (fs.NArg() != 1 || !validRole(fs.Arg(0))) {
		return fail("rol no válido: use `marcato user role <id> agent|supervisor|admin`")
	}

	var hash string
	if action == "add" || action == "passwd" {
		if !*pwStdin {
			return fail("falta --password-stdin (la clave no se acepta como argumento)")
		}
		if fi, err := stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return fail("la entrada es un terminal y la clave se vería al teclearla; use la forma segura del ejemplo\n\n%s", userUsage)
		}
		line, err := bufio.NewReaderSize(stdin, 4096).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fail("no se pudo leer la clave: %v", err)
		}
		pw := trimEOL(line)
		if err := validatePassword(pw); err != nil {
			return fail("%v", err)
		}
		if hash, err = hashPassword(pw); err != nil {
			return fail("no se pudo calcular el hash: %v", err)
		}
	}
	if action == "add" && !validRole(*role) {
		return fail("rol no válido: use agent, supervisor o admin")
	}

	dsn := os.Getenv("MARCATO_DATABASE_URL")
	if dsn == "" {
		return fail("falta la variable de entorno MARCATO_DATABASE_URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := openPG(ctx, dsn)
	if err != nil {
		return fail("%v", err)
	}
	defer st.Close()

	switch action {
	case "add":
		err = st.CreateUser(ctx, newUser{Username: id, Name: *name, Role: *role, Hash: hash})
	case "passwd":
		err = st.SetPassword(ctx, id, hash)
	case "disable":
		err = st.SetActive(ctx, id, false)
	case "enable":
		err = st.SetActive(ctx, id, true)
	case "role":
		err = st.SetRole(ctx, id, fs.Arg(0))
	default:
		io.WriteString(errOut, userUsage)
		return 2
	}
	if err != nil {
		return fail("%v", err)
	}
	fmt.Fprintf(out, "listo: %s %s\n", action, id)
	return 0
}

func trimEOL(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
