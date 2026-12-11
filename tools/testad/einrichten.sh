#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Test-AD für die Integrationstests: Samba 4 als Domänencontroller der
# Domäne bs.test mit LDAPS über eine eigene CA (das Zertifikat, das Samba
# selbst erzeugt, hat eine negative Seriennummer, die Go ablehnt), einer
# Test-OU mit delegierten Rechten wie aus tools/ad/rechte-delegieren.ps1 und
# einigen Konten. Nur Testdaten, nur für eine Wegwerf-Umgebung: das Skript
# überschreibt /etc/samba/smb.conf und die Samba-Datenbank.
#
# Aufruf (als root): sh tools/testad/einrichten.sh <arbeitsordner>
# Danach stehen die Variablen für go test in <arbeitsordner>/umgebung.sh.
set -eu
DIR=${1:?Arbeitsordner fehlt}
mkdir -p "$DIR/tls"
DIR=$(cd "$DIR" && pwd)
REALM=BS.TEST
DOMAIN=BS
BASE="DC=bs,DC=test"
ADMINPW='Admin!Test-2026-ad'
SVCPW='Dienst!Test-2026-ad'
TESTOU="OU=Test,$BASE"
ZWEITOU="OU=Zweite,$BASE"

# Samba-Tool mit dem Python, für das die Samba-Module gebaut sind
# (z. B. SAMBA_TOOL="python3.12 /usr/bin/samba-tool").
SAMBA_TOOL=${SAMBA_TOOL:-samba-tool}

pkill -x samba 2>/dev/null || true
rm -f /etc/samba/smb.conf
rm -rf /var/lib/samba/private/* /var/lib/samba/*.tdb /var/lib/samba/*.ldb /var/cache/samba/* 2>/dev/null || true

$SAMBA_TOOL domain provision --realm=$REALM --domain=$DOMAIN --server-role=dc \
  --dns-backend=NONE --adminpass="$ADMINPW" --use-rfc2307 >/dev/null

# Eigene CA und Serverzertifikat mit positiver Seriennummer.
cd "$DIR/tls"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=OpenExclusa Test-CA" \
  -set_serial 4242 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 4243 -days 30 -out server.pem -extfile ext.cnf 2>/dev/null
chmod 600 server.key

sed -i "/\[global\]/a\\
\ttls enabled = yes\\
\ttls keyfile = $DIR/tls/server.key\\
\ttls certfile = $DIR/tls/server.pem\\
\ttls cafile = $DIR/tls/ca.pem\\
\tldap server require strong auth = yes\\
\tinterfaces = 127.0.0.1\\
\tbind interfaces only = yes" /etc/samba/smb.conf

export LDAPTLS_CACERT="$DIR/tls/ca.pem"
samba -D
i=0
until ldapsearch -LLL -H ldaps://127.0.0.1 -x -D "Administrator@bs.test" -w "$ADMINPW" -b "$BASE" -s base dn >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "Samba antwortet nicht"; exit 1; }; sleep 1
done

st() { $SAMBA_TOOL "$@" -H /var/lib/samba/private/sam.ldb >/dev/null; }
st ou add "$TESTOU"
st ou add "OU=Abteilung A,$TESTOU"
st ou add "$ZWEITOU"
st ou add "OU=Gesperrt,$BASE"
st ou add "OU=Mitarbeitende,$BASE"
st ou add "OU=Gruppen,$BASE"
st group add "Abteilung Bau" --groupou="OU=Gruppen"
st group add "Laufwerk Projekte" --groupou="OU=Test"
st group add "Laufwerk Archiv" --groupou="OU=Test"
st user add svc-exclusa "$SVCPW" --use-username-as-cn
st user add eva.fuchs 'Eva!Test-2026-ad' --given-name=Eva --surname=Fuchs --userou="OU=Test" --mail-address=eva.fuchs@bs.test
st user add max.dachs 'Max!Test-2026-ad' --given-name=Max --surname=Dachs --userou="OU=Test"
st user add ina.kranich 'Ina!Test-2026-ad' --given-name=Ina --surname=Kranich --userou="OU=Abteilung A,OU=Test"
st user add adm-test 'Adm!Test-2026-ad' --given-name=Adm --surname=Test --userou="OU=Test"
st user add anna.berg 'Anna!Test-2026-ad' --given-name=Anna --surname=Berg --userou="OU=Mitarbeitende"
st user add otto.zweit 'Otto!Test-2026-ad' --given-name=Otto --surname=Zweit --userou="OU=Zweite"
st group addmembers "Domain Admins" adm-test
st group addmembers "Laufwerk Projekte" eva.fuchs
# Häufige Fehlkonfiguration für die Missbrauchsprobe: eine Gruppe in einer
# freigegebenen OU, die selbst Mitglied der Domänen-Admins ist.
st group add "IT-Admins" --groupou="OU=Gruppen"
st group addmembers "Domain Admins" "IT-Admins"

# Gruppen, die in OpenExclusa eine Rolle vergeben (die Tests tragen die
# Zuordnung selbst ein): eine direkte, eine darin verschachtelte und eine für
# die Anbindung eines Obermandanten; dazu je ein Mitglied, das sich noch nie
# an OpenExclusa angemeldet hat.
st group add "Rolle-Admins" --groupou="OU=Gruppen"
st group add "Rolle-Unter" --groupou="OU=Gruppen"
st group add "Rolle-Haupt" --groupou="OU=Gruppen"
st group addmembers "Rolle-Admins" "Rolle-Unter"
st user add rolf.rolle 'Rolf!Test-2026-ad' --given-name=Rolf --surname=Rolle --userou="OU=Test"
st user add nina.nest 'Nina!Test-2026-ad' --given-name=Nina --surname=Nest --userou="OU=Test"
st user add hans.haupt 'Hans!Test-2026-ad' --given-name=Hans --surname=Haupt --userou="OU=Test"
st group addmembers "Rolle-Admins" rolf.rolle
st group addmembers "Rolle-Unter" nina.nest
st group addmembers "Rolle-Haupt" hans.haupt

# Für die Schutzliste: ein Konto, das einer Gruppe nur über die primäre
# Gruppe angehört (im Attribut member der Gruppe steht es dann nicht).
st group add "Schutz-Primaer" --groupou="OU=Gruppen"
st user add pia.primaer 'Pia!Test-2026-ad' --given-name=Pia --surname=Primaer --userou="OU=Test"
st group addmembers "Schutz-Primaer" pia.primaer
st user setprimarygroup pia.primaer "Schutz-Primaer"

# Konten, die OpenExclusa an Merkmalen von selbst als geschützt erkennen soll:
# Dienstkonto mit SPN, Delegierung in drei Spielarten, Mitglied von DnsAdmins
# (auch über eine eigene Gruppe), Replikationsrecht an der Domäne direkt und
# über eine Gruppe (das Recht selbst wird weiter unten erteilt).
for u in svc-web del.jeder del.protokoll del.dienst dora.dns nils.netz rita.direkt rudi.gruppe; do
  st user add $u "Merkmal!Test-2026-ad" --userou="OU=Test" --use-username-as-cn
done
st spn add HTTP/web.bs.test svc-web
st delegation for-any-service del.jeder on
st delegation for-any-protocol del.protokoll on
st delegation add-service del.dienst HTTP/web.bs.test
# Ohne DNS-Dienst legt Samba die Gruppe DnsAdmins nicht an.
$SAMBA_TOOL group add "DnsAdmins" -H /var/lib/samba/private/sam.ldb >/dev/null 2>&1 || true
st group addmembers "DnsAdmins" dora.dns
st group add "Netz-Admins" --groupou="OU=Gruppen"
st group addmembers "DnsAdmins" "Netz-Admins"
st group addmembers "Netz-Admins" nils.netz
st group add "Abgleich" --groupou="OU=Gruppen"
st group addmembers "Abgleich" rudi.gruppe
# „Wer hat Zugriff?“: verschachtelt, je ein Mitglied innerhalb und außerhalb
# der Freigaben (Administrator in CN=Users), eine Untergruppe außerhalb
# (CN=Users) mit einem Konto innerhalb, dazu eine leere Gruppe.
st group add "Zugriff-Probe" --groupou="OU=Gruppen"
st group add "Zugriff-Innen" --groupou="OU=Test"
st group add "Zugriff-Aussen"
st group add "Leer-Probe" --groupou="OU=Gruppen"
st group addmembers "Zugriff-Innen" ina.kranich
st group addmembers "Zugriff-Aussen" anna.berg
st group addmembers "Zugriff-Probe" "Zugriff-Innen,Zugriff-Aussen,Administrator,max.dachs"

# Ein gewöhnliches Konto in „Protected Users“: Die Mitgliedschaft schützt das
# Konto, OpenExclusa darf sie nicht entfernen.
st user add paul.protected 'Paul!Test-2026-ad' --given-name=Paul --surname=Protected --userou="OU=Test"
st group addmembers "Protected Users" paul.protected

# max.dachs sperren: lockoutTime direkt setzen (Samba zählt Fehlversuche
# über LDAP-Binds nicht zuverlässig).
cat > "$DIR/sperre.ldif" <<LDIF
dn: CN=Max Dachs,$TESTOU
changetype: modify
replace: lockoutTime
lockoutTime: 133000000000000000
LDIF
ldapmodify -H ldaps://127.0.0.1 -x -D "Administrator@bs.test" -w "$ADMINPW" -f "$DIR/sperre.ldif" >/dev/null

# UPN-Endungen: eine für die Gesamtstruktur, eine nur für die OU „Zweite“.
cat > "$DIR/upn.ldif" <<LDIF
dn: CN=Partitions,CN=Configuration,$BASE
changetype: modify
add: uPNSuffixes
uPNSuffixes: firma.example

dn: $ZWEITOU
changetype: modify
add: uPNSuffixes
uPNSuffixes: zweite.example
LDIF
ldapmodify -H ldaps://127.0.0.1 -x -D "Administrator@bs.test" -w "$ADMINPW" -f "$DIR/upn.ldif" >/dev/null

SID=$(ldapsearch -LLL -o ldif-wrap=no -H ldaps://127.0.0.1 -x -D "Administrator@bs.test" -w "$ADMINPW" -b "$BASE" \
  "(sAMAccountName=svc-exclusa)" objectSid | awk '/^objectSid::/{print $2}' | base64 -d | od -An -tu1 | tr -s ' \n' ' ')
# objectSid binär → S-1-5-21-...
SID=$(python3 - "$SID" <<'PY'
import sys
b=[int(x) for x in sys.argv[1].split()]
rev,cnt=b[0],b[1]
auth=int.from_bytes(bytes(b[2:8]),'big')
subs=[int.from_bytes(bytes(b[8+4*i:12+4*i]),'little') for i in range(cnt)]
print('S-%d-%d-%s'%(rev,auth,'-'.join(map(str,subs))))
PY
)

# Replikationsrecht (DS-Replication-Get-Changes-All) am Domänenkopf für ein
# Konto und für eine Gruppe.
sidvon() {
  ldapsearch -LLL -o ldif-wrap=no -H ldaps://127.0.0.1 -x -D "Administrator@bs.test" -w "$ADMINPW" -b "$BASE" \
    "(sAMAccountName=$1)" objectSid | awk '/^objectSid::/{print $2}' | base64 -d | python3 -c '
import sys
b=sys.stdin.buffer.read()
subs=[int.from_bytes(b[8+4*i:12+4*i],"little") for i in range(b[1])]
print("S-%d-%d-%s"%(b[0],int.from_bytes(b[2:8],"big"),"-".join(map(str,subs))))'
}
for WER in rita.direkt Abgleich; do
  $SAMBA_TOOL dsacl set -H /var/lib/samba/private/sam.ldb --objectdn="$BASE" \
    --sddl="(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;$(sidvon $WER))" >/dev/null
done

USER=bf967aba-0de6-11d0-a285-00aa003049e2
GROUP=bf967a9c-0de6-11d0-a285-00aa003049e2
# Wie rechte-delegieren.ps1 (Modi Konten, Gruppen, Verschieben) auf beide OUs.
for OU in "$TESTOU" "$ZWEITOU" "OU=Gruppen,$BASE"; do
  for ACE in \
    "(OA;CI;CCDC;$USER;;$SID)" \
    "(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;$USER;$SID)" \
    "(OA;CIIO;RPWP;28630ebf-41d5-11d1-a9c1-0000f80367c1;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a68-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a0a-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967915-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;f0f8ff8e-1191-11d0-a060-00aa006c33ed;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a41-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967953-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967961-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a55-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf96794f-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a49-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;28630ebb-41d5-11d1-a9c1-0000f80367c1;$USER;$SID)" \
    "(OA;CIIO;RPWP;3e0abfd0-126a-11d0-a060-00aa006c33ed;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967950-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf9679f7-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;f0f8ffa3-1191-11d0-a060-00aa006c33ed;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf96793f-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf967a0e-0de6-11d0-a285-00aa003049e2;$USER;$SID)" \
    "(OA;CIIO;RPWP;bf9679c0-0de6-11d0-a285-00aa003049e2;$GROUP;$SID)"; do
    $SAMBA_TOOL dsacl set -H /var/lib/samba/private/sam.ldb --objectdn="$OU" --sddl="$ACE" >/dev/null
  done
done

# Wie rechte-delegieren.ps1, Modus GruppenAnlegen: Gruppen in OU=Gruppen anlegen.
$SAMBA_TOOL dsacl set -H /var/lib/samba/private/sam.ldb --objectdn="OU=Gruppen,$BASE" --sddl="(OA;CI;CC;$GROUP;;$SID)" >/dev/null

cat > "$DIR/umgebung.sh" <<ENV
export OPENEXCLUSA_TEST_AD='ldaps://127.0.0.1:636|CN=svc-exclusa,CN=Users,$BASE|$SVCPW|$BASE|$TESTOU'
export OPENEXCLUSA_TEST_AD_CA="\$(cat '$DIR/tls/ca.pem')"
export OPENEXCLUSA_TEST_AD_ZWEIT='$ZWEITOU'
ENV
echo "Test-AD bereit: $DIR/umgebung.sh"
