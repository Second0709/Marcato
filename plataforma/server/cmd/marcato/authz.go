package main

// Permisos (hito 5.0, punto 4). Todo se decide en el servidor: el rol sale de la base al
// iniciar sesión, queda en la sesión y se comprueba en cada comando. Nada de lo que envíe
// el cliente puede cambiarlo.

const (
	roleAgent      = "agent"
	roleSupervisor = "supervisor"
	roleAdmin      = "admin"
)

// permissions es la tabla central acción -> roles. Lo que no figure aquí está denegado.
// Las acciones futuras (supervisor.*, admin.*) se añaden aquí.
var permissions = map[string][]string{
	"agent.login":          {roleAgent},
	"agent.logout":         {roleAgent},
	"agent.pause":          {roleAgent},
	"agent.resume":         {roleAgent},
	"agent.dial_requested": {roleAgent},
	"agent.hangup":         {roleAgent},
	"agent.disposition":    {roleAgent},
}

func authorize(role, action string) bool {
	for _, r := range permissions[action] {
		if r == role {
			return true
		}
	}
	return false
}

func validRole(role string) bool {
	return role == roleAgent || role == roleSupervisor || role == roleAdmin
}
