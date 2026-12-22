#!/usr/bin/env python3
"""Static release checks for the custom Signal LAN fork (not a runtime certification)."""
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

root = Path(__file__).resolve().parents[1]
errors = []
def check(condition, message):
    if not condition:
        errors.append(message)

def read(path):
    p = root / path
    if not p.is_file():
        errors.append(f"Required file missing: {path}")
        return ""
    return p.read_text(encoding="utf-8")

settings = json.loads(read("app/src/main/assets/server-config.json"))
check(settings.get("mode") == "LOCAL_LAN", "Must be LAN-only")
check(settings.get("localAuthOnly") is True, "Public registration must be disabled")
security = settings.get("security", {})
check(security.get("requireHttps") is True and security.get("validateCertificates") is True and security.get("allowCleartext") is False, "HTTPS / certificate verification must be enabled")
services = settings.get("services", {})
required = ["signalApi", "localAuthApi", "ntfy", "cdn0", "cdn2", "cdn3", "storage", "svr2", "callingSfu", "tus"]
for service in sorted(set(required) | set(services)):
    url = services.get(service, "")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    check(parts.scheme == "https" and bool(host) and parts.username is None and parts.password is None and not parts.query and not parts.fragment,
          f"{service} must be HTTPS and not contain embedded credentials, query or fragment")
    check(host == "myapp.com" or host.endswith(".myapp.com"), f"{service} must use myapp.com or its subdomains")
for name in ("publisherToken", "adminToken", "internalToken", "secretKey", "privateKey"):
    check(name not in str(settings), f"Do not embed {name} in an APK")

android_ns = "{http://schemas.android.com/apk/res/android}"
manifest = ET.fromstring(read("app/src/main/AndroidManifest.xml"))
app = manifest.find("application")
check(app is not None and app.get(android_ns + "usesCleartextTraffic") == "false", "Disallow cleartext traffic")
services_in_manifest = {s.get(android_ns + "name"): s for s in manifest.findall(".//service")}
check(".push.NtfyPushService" in services_in_manifest, "Embedded ntfy service missing")
if ".push.NtfyPushService" in services_in_manifest:
    check(services_in_manifest[".push.NtfyPushService"].get(android_ns + "exported") == "false", "ntfy service must be private")
check(".gcm.FcmReceiveService" not in services_in_manifest, "FCM receiver is still registered")
permissions = {p.get(android_ns + "name") for p in manifest.findall("uses-permission")}
for p in ("android.permission.INTERNET", "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING", "android.permission.POST_NOTIFICATIONS", "android.permission.RECEIVE_BOOT_COMPLETED"):
    check(p in permissions, f"Missing Android permission {p}")

client = read("app/src/main/java/org/thoughtcrime/securesms/registration/local/LocalDeviceAuthClient.kt")
key = read("app/src/main/java/org/thoughtcrime/securesms/registration/local/LocalDeviceAuthKeyStore.kt")
controller = read("app/src/main/java/org/thoughtcrime/securesms/registration/v2/AppRegistrationNetworkController.kt")
ntfy = read("app/src/main/java/org/thoughtcrime/securesms/push/NtfyPushService.kt")
for value in ("signCompletion(", '"signature", signature', "LanDeviceNotAuthorizedException", "/v1/local-auth/complete"):
    check(value in client, f"Missing signed two-factor completion: {value}")
for value in ("AndroidKeyStore", "SHA256withECDSA", "signal-local-auth-v1", "signal-local-auth-complete-v1"):
    check(value in key, f"Missing Keystore proof {value}")
check("localAuth.isCompletedSession(sessionId)" in controller, "Registration must verify completed signed session")
check("registerNtfyTopic()" in ntfy and "MessageFetchJob()" in ntfy, "ntfy must receive opaque wake and fetch Signal messages")
check("FirebaseMessaging" not in ntfy and "FirebaseApp" not in ntfy, "ntfy must not depend on Firebase")
for transport in (client, ntfy):
    check("instanceFollowRedirects = false" in transport, "LAN auth and ntfy redirects must be disabled")
    check("openConnection(Proxy.NO_PROXY)" in transport, "LAN auth and ntfy must not use a system HTTP proxy")

network = read("app/src/main/java/org/thoughtcrime/securesms/push/SignalServiceNetworkAccess.kt")
check("val DNS: Dns = LanDns()" in network, "LAN DNS guard required")
check("LanOriginInterceptor.forConfig(endpoints)" in network, "LAN origin guard required")
check("= uncensoredConfiguration" in network, "Public Signal fallback must be disabled")
check("LocalServerTrustStore(context)" in network, "Missing private CA trust")
check("CustomDns(\"1.1.1.1\")" not in network, "Public Cloudflare DNS must be absent")

gradle = read("app/build.gradle.kts")
check("lanDocument" in gradle and "Release blocked" in gradle, "Gradle must read LAN JSON and block unconfigured releases")
check("https://chat.staging.signal.org" not in gradle and "https://updates.signal.org" not in gradle, "Public flavor or updater URLs remain")
check("updates2.signal.org" not in read("app/src/main/java/org/thoughtcrime/securesms/s3/S3.kt"), "Public S3 host remains")
calling_assets = read("app/src/main/java/org/thoughtcrime/securesms/service/webrtc/CallingAssets.kt")
check("updates2.signal.org" not in calling_assets and "path = \"/static/android/calling/" in calling_assets, "Calling assets must use the configured LAN CDN path, never a public host")
s3_client = read("app/src/main/java/org/thoughtcrime/securesms/s3/S3.kt")
check("BuildConfig.SIGNAL_CDN_URL" in s3_client and "URI(base.scheme" in s3_client, "Static asset requests must use the configured LAN CDN origin")
check('buildConfigField("String", "SIGNAL_CDN_URL", lanQuoted(lanService("cdn0")))' in gradle, "SIGNAL_CDN_URL must come from the LAN server manifest")
check('"MANAGES_APP_UPDATES", "true"' not in gradle, "Public APK updater must be disabled in every variant")
check("libs.firebase.messaging" not in gradle, "Firebase Messaging runtime dependency must be removed")
check("firebase-messaging =" not in read("gradle/libs.versions.toml"), "Firebase Messaging version catalog entry remains")
check("LAN1." in read("app/src/main/java/org/thoughtcrime/securesms/registration/local/LocalDeviceAuthClient.kt"), "Signed LAN registration ticket required")

if errors:
    print("LAN static check FAILED:")
    for error in errors:
        print(" -", error)
    sys.exit(1)
print("LAN static check passed (does not certify compilation, backend, cryptography or devices).")
