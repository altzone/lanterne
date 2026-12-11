#!/bin/bash
# Signe l'application Mac construite par Wails (build/bin/Lanterne.app),
# en fait une image disque (build/bin/Lanterne-macos.dmg) et, si les secrets
# Apple sont fournis, la fait notariser. Utilisé par la CI et la publication.
#
# Variables d'environnement facultatives (voir docs/macos.md) :
#   MACOS_CERTIFICATE_P12, MACOS_CERTIFICATE_PASSWORD   certificat Developer ID
#   APPLE_API_KEY_P8, APPLE_API_KEY_ID, APPLE_API_ISSUER_ID   notarisation
#
# Sans certificat, l'application reçoit une signature « ad hoc » : macOS
# affiche alors l'avertissement habituel (développeur non identifié), que
# l'on passe par Réglages Système → Confidentialité et sécurité → Ouvrir
# quand même, au lieu de dire l'application « endommagée ».
set -euo pipefail

app=build/bin/Lanterne.app
dmg=build/bin/Lanterne-macos.dmg
tmp="${RUNNER_TEMP:-$(mktemp -d)}"
identity=""

if [ -n "${MACOS_CERTIFICATE_P12:-}" ]; then
  # Le certificat va dans un trousseau temporaire, détruit en sortant.
  kc="$tmp/signature.keychain-db"
  kcpass="$(uuidgen)"
  trap 'security delete-keychain "$kc" 2> /dev/null || true' EXIT
  printf '%s' "$MACOS_CERTIFICATE_P12" | base64 --decode > "$tmp/cert.p12"
  security create-keychain -p "$kcpass" "$kc"
  security set-keychain-settings -lut 3600 "$kc"
  security unlock-keychain -p "$kcpass" "$kc"
  security import "$tmp/cert.p12" -k "$kc" -P "${MACOS_CERTIFICATE_PASSWORD:-}" -T /usr/bin/codesign
  rm -f "$tmp/cert.p12"
  security set-key-partition-list -S apple-tool:,apple: -s -k "$kcpass" "$kc" > /dev/null
  security list-keychains -d user -s "$kc" $(security list-keychains -d user | tr -d '"')
  identity="$(security find-identity -v -p codesigning "$kc" | grep 'Developer ID Application' | head -1 | sed -E 's/.*"(.*)".*/\1/')"
  if [ -z "$identity" ]; then
    echo "::error::aucune identité « Developer ID Application » dans le certificat"
    exit 1
  fi
  # Exécution renforcée (hardened runtime) et horodatage : exigés par la
  # notarisation.
  codesign --force --options runtime --timestamp --sign "$identity" "$app"
  echo "Signé : $identity"
else
  codesign --force --deep --sign - "$app"
  echo "Signature ad hoc (pas de certificat Developer ID)"
fi
codesign --verify --strict --verbose=2 "$app"

stage="$tmp/dmg"
rm -rf "$stage"
mkdir -p "$stage"
cp -R "$app" "$stage/"
ln -s /Applications "$stage/Applications"
rm -f "$dmg"
hdiutil create -volname Lanterne -srcfolder "$stage" -ov -format UDZO "$dmg"

if [ -n "$identity" ]; then
  codesign --force --timestamp --sign "$identity" "$dmg"
  if [ -n "${APPLE_API_KEY_P8:-}" ]; then
    # Apple vérifie l'application et délivre un ticket, agrafé à l'image :
    # Gatekeeper l'ouvre alors sans avertissement, même hors ligne.
    key="$tmp/AuthKey.p8"
    printf '%s' "$APPLE_API_KEY_P8" > "$key"
    xcrun notarytool submit "$dmg" --key "$key" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID" --wait --timeout 20m
    rm -f "$key"
    xcrun stapler staple "$dmg"
    spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
  fi
fi
ls -la "$dmg"
