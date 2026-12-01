// SPDX-License-Identifier: AGPL-3.0-only

// Package einheiten enthält die systemd-Units von OpenExclusa. Das
// Debian-Paket legt sie nach /usr/lib/systemd/system; ohne Paket schreibt
// `openexclusa installieren` sie mit dem Pfad des Programms nach
// /etc/systemd/system.
package einheiten

// Programm: Pfad des Programms im Paket.
const Programm = "/usr/bin/openexclusa"

// Service: der Dienst. Startoptionen stehen in /etc/openexclusa/openexclusa.env.
// Mit HTTPS durch OpenExclusa übergibt openexclusa.socket Port 443; der
// Dienst braucht dafür keine Capability. AF_NETLINK braucht er für die
// Adressen der Netzwerkkarten (Vorschläge in der Einrichtung).
const Service = `[Unit]
Description=OpenExclusa (Benutzerverwaltung im Active Directory)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=svc_openexclusa
Group=svc_openexclusa
EnvironmentFile=/etc/openexclusa/openexclusa.env
ExecStart=/usr/bin/openexclusa starten
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/openexclusa
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
`

// Socket: Port 443 für HTTPS durch OpenExclusa (nicht hinter einem Proxy).
const Socket = `[Unit]
Description=OpenExclusa: HTTPS-Port der Oberfläche

[Socket]
ListenStream=443
BindIPv6Only=both
NoDelay=true
Service=openexclusa.service

[Install]
WantedBy=sockets.target
`

// Namen der Units in der Reihenfolge, in der sie geschrieben werden.
var Namen = []string{"openexclusa.service", "openexclusa.socket"}

// Inhalt liefert den Text einer Unit.
func Inhalt(name string) (string, bool) {
	switch name {
	case "openexclusa.service":
		return Service, true
	case "openexclusa.socket":
		return Socket, true
	}
	return "", false
}
