#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Linux: geçici bir HOME ile sertifikayı kurar, servisi açar, doğru ve yabancı istekleri dener. Kart gerekmez.
set -eu
EXE=$(realpath "${1:?kullanım: uctan-uca.sh <hokka>}")
export HOME="$(mktemp -d)"
unset XDG_DATA_HOME XDG_CONFIG_HOME XDG_STATE_HOME || true
# Masaüstünde soru çıkmasın: yanıtlanamayan soru izin verilmemiş sayılır.
export DBUS_SESSION_BUS_ADDRESS=unix:path=/yok
FF="$HOME/.mozilla/firefox/deneme.default"
mkdir -p "$FF"
certutil -N -d "sql:$FF" --empty-password
firefox_guveni() { certutil -L -d "sql:$FF" | grep hokka-yerel | grep -q "C,,"; }
"$EXE" --kur
firefox_guveni
certutil -D -d "sql:$FF" -n hokka-yerel
"$EXE" --kur # sonradan eklenen profil
firefox_guveni
certutil -L -d "sql:$HOME/.pki/nssdb" | grep hokka-yerel
VERI="$HOME/.local/share/hokka"
test "$(stat -c %a "$VERI/yerel.key")" = 600
"$EXE" --kaldir
GUNLUK="$HOME/.local/state/hokka/hokka.log"
"$EXE" > "$HOME/cikti" 2>&1 & # sertifikayı kendisi kurmalı
PID=$!
KOK=; test "$(id -u)" = 0 || KOK=sudo
DENEME=/opt/hokka-deneme
trap 'kill $PID 2>/dev/null || true; $KOK rm -rf $DENEME; cat "$HOME/cikti" "$GUNLUK"' EXIT
sleep 5
grep -q "başladı" "$GUNLUK" # çıktı yönlendirilse de kayıt dosyası açılır
firefox_guveni
certutil -L -d "sql:$HOME/.pki/nssdb" | grep hokka-yerel
AD=local.pwsigner.ark-teknoloji.com
istek() { # kod, origin, sunucu:port, ek curl secenekleri
    beklenen=$1 origin=$2 adres=$3; shift 3
    : > "$HOME/yanit"
    kod=$("$CURL" -s -o "$HOME/yanit" -w '%{http_code}' --cacert "$VERI/yerel.pem" --resolve "$AD:16357:127.0.0.1" -H "Origin: $origin" "$@" "$adres" || true)
    echo "$adres $origin -> $kod"
    test "$kod" = "$beklenen"
}
P=$(printf '{"action":"initialize","transactionUUID":"x"}' | base64 -w0)
# curl bir tarayıcı değildir: kullanıcı onaylamadan yanıt alamaz.
CURL=$(realpath "$(command -v curl)")
istek 000 https://ogn.saglik.gov.tr "https://$AD:16357/" --form-string "parameters=$P"
istek 000 https://giris.uyap.gov.tr http://localhost:5975/api/v1/signature/getCertificates
grep -q "Tanınmayan program reddedildi: $CURL" "$GUNLUK"
# Yalnızca root'un değiştirebildiği, tarayıcı adını taşıyan kopya tarayıcı sayılır.
$KOK install -D -o root -g root -m 755 "$CURL" $DENEME/chromium
CURL=$DENEME/chromium
istek 200 https://ogn.saglik.gov.tr "https://$AD:16357/" --form-string "parameters=$P"
grep -q '"responseCode":"0"' "$HOME/yanit"
istek 403 http://yabanci.example "https://$AD:16357/" --form-string "parameters=$P"
istek 200 https://ebysegitim.meb.gov.tr https://localhost:9001/ -d '{"method":"VERSION"}'
istek 403 http://yabanci.example https://localhost:9001/ -d '{"method":"VERSION"}'
istek 200 https://giris.uyap.gov.tr http://localhost:5975/api/v1/signature/getCertificates
istek 403 https://ogn.saglik.gov.tr http://localhost:5975/api/v1/signature/getCertificates
kill $PID
"$EXE" --yenile
firefox_guveni
"$EXE" --kaldir
test ! -e "$VERI/yerel.key"
if certutil -L -d "sql:$FF" | grep -q hokka-yerel; then exit 1; fi
echo "uctan uca: tamam"
