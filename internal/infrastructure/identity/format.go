// Package identity resolve o usuário corporativo ativo e o hostname da estação
// satisfazendo a porta domain.IdentityResolver de forma multiplataforma.
package identity

import "strings"

// FallbackSystemUser é o identificador padrão quando não há sessão interativa
// ativa nem usuário de processo não-privilegiado identificável.
const FallbackSystemUser = "SYSTEM"

// FormatWindowsIdentity normaliza e formata domínio e usuário no padrão corporativo
// Windows (DOMÍNIO\usuário). Valores vazios ou apenas espaços/NUL retornam FallbackSystemUser.
func FormatWindowsIdentity(domainName, userName string) string {
	userClean := cleanIdentityField(userName)
	if userClean == "" {
		return FallbackSystemUser
	}
	if strings.Contains(userClean, `\`) {
		return userClean
	}
	domainClean := cleanIdentityField(domainName)
	if domainClean != "" {
		return domainClean + `\` + userClean
	}
	return userClean
}

func cleanIdentityField(s string) string {
	return strings.Trim(s, " \t\r\n\v\f\x00")
}

func isSystemAccount(name string) bool {
	switch strings.ToUpper(cleanIdentityField(name)) {
	case "SYSTEM",
		`NT AUTHORITY\SYSTEM`,
		"LOCAL SYSTEM",
		"LOCALSERVICE",
		`NT AUTHORITY\LOCAL SERVICE`,
		"NETWORKSERVICE",
		`NT AUTHORITY\NETWORK SERVICE`:
		return true
	default:
		return false
	}
}

// resolveWindowsUser aplica a cadeia de resolução de identidade no Windows:
//  1. Sessão interativa ativa no console (WTS -> DOMÍNIO\usuário);
//  2. Usuário do processo atual (útil em execução interativa fora de sessão SYSTEM);
//  3. Fallback seguro para "SYSTEM" quando rodando como serviço sem usuário logado.
func resolveWindowsUser(
	lookupSession func() (domainName, userName string, ok bool),
	lookupProcess func() (string, error),
) string {
	if lookupSession != nil {
		if domainName, userName, ok := lookupSession(); ok {
			formatted := FormatWindowsIdentity(domainName, userName)
			if formatted != FallbackSystemUser && !isSystemAccount(formatted) {
				return formatted
			}
		}
	}

	if lookupProcess != nil {
		if procUser, err := lookupProcess(); err == nil {
			trimmed := cleanIdentityField(procUser)
			if trimmed != "" && !isSystemAccount(trimmed) {
				return trimmed
			}
		}
	}

	return FallbackSystemUser
}
