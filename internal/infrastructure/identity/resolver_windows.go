//go:build windows

package identity

import (
	"os"
	"os/user"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// WTSGetActiveConsoleSessionId retorna 0xFFFFFFFF quando não há sessão de console ativa.
	wtsNoActiveConsoleSession uint32  = 0xFFFFFFFF
	wtsCurrentServerHandle    uintptr = 0

	// Códigos WTS_INFO_CLASS da API WTSQuerySessionInformationW.
	wtsUserName   uint32 = 5
	wtsDomainName uint32 = 7

	defaultIdentityCacheTTL = 5 * time.Second
)

var (
	// Importante: WTSGetActiveConsoleSessionId é exportada por kernel32.dll (não por wtsapi32.dll).
	// NewLazySystemDLL garante carregamento exclusivamente de System32, prevenindo DLL hijacking.
	kernel32DLL                    = windows.NewLazySystemDLL("kernel32.dll")
	procWTSGetActiveConsoleSession = kernel32DLL.NewProc("WTSGetActiveConsoleSessionId")

	wtsapi32DLL              = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInfoW = wtsapi32DLL.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory        = wtsapi32DLL.NewProc("WTSFreeMemory")
)

// SystemResolver resolve o usuário corporativo da sessão interativa ativa no Windows
// (DOMÍNIO\usuário via wtsapi32.dll com fallback para SYSTEM) e o hostname da estação.
// Mantém cache curto com sync.RWMutex para não impactar a latência do Data Plane.
type SystemResolver struct {
	mu         sync.RWMutex
	cachedUser string
	cachedAt   time.Time
	ttl        time.Duration
}

// NewSystemResolver cria o resolvedor de identidade no Windows com cache curto de 5s.
func NewSystemResolver() *SystemResolver {
	return &SystemResolver{
		ttl: defaultIdentityCacheTTL,
	}
}

// CurrentUser retorna o usuário ativo no formato DOMÍNIO\usuário (ou usuário local)
// com fallback seguro para "SYSTEM" quando não houver sessão interativa ativa.
func (r *SystemResolver) CurrentUser() string {
	now := time.Now()
	r.mu.RLock()
	if r.cachedUser != "" && now.Sub(r.cachedAt) < r.ttl {
		cached := r.cachedUser
		r.mu.RUnlock()
		return cached
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	// Double-checked locking: outra goroutine pode ter renovado o cache durante a espera pelo Lock.
	if r.cachedUser != "" && time.Since(r.cachedAt) < r.ttl {
		return r.cachedUser
	}

	resolved := resolveWindowsUser(queryActiveConsoleSession, lookupCurrentProcessUser)
	r.cachedUser = resolved
	r.cachedAt = time.Now()
	return resolved
}

// Hostname retorna o nome da estação Windows.
func (*SystemResolver) Hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown-host"
	}
	return h
}

func lookupCurrentProcessUser() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func queryActiveConsoleSession() (domainName, userName string, ok bool) {
	sid, _, _ := procWTSGetActiveConsoleSession.Call()
	sessionID := uint32(sid)
	if sessionID == wtsNoActiveConsoleSession {
		return "", "", false
	}

	userName, ok = queryWTSString(sessionID, wtsUserName)
	if !ok || cleanIdentityField(userName) == "" {
		return "", "", false
	}

	// Domínio é melhor esforço: sessões locais ou de conta Microsoft podem vir vazias.
	domainName, _ = queryWTSString(sessionID, wtsDomainName)
	return domainName, userName, true
}

func queryWTSString(sessionID uint32, infoClass uint32) (string, bool) {
	// Declaramos *uint16 diretamente (em vez de uintptr) para manter o uso de
	// unsafe.Pointer estritamente compatível com as regras de go vet e do GC do Go.
	var bufPtr *uint16
	var bytesReturned uint32

	ret, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&bufPtr)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if ret == 0 || bufPtr == nil {
		return "", false
	}
	// WTSQuerySessionInformationW aloca buffer na heap nativa do Windows; defer garante
	// liberação via WTSFreeMemory antes de retornar, evitando vazamento de memória.
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(bufPtr)))

	return windows.UTF16PtrToString(bufPtr), true
}
