/* Existing mesh-server/internal/authn/device_keys.go revocation framing.
 * The caller injects the existing account signer; no cryptography or I/O here. */
#include <ziran_value.h>
#include <math.h>
#include <stddef.h>

static zx_value namespace_check;

static zx_value get(zx_value value, const char *name) {
  return zxv_get(value, zxv_string(name));
}

static int hex(zx_value value, size_t size) {
  if (!zxv_is_string(value) || zxv_length(value) != size) {
    return 0;
  }
  for (size_t i = 0; i < size; i++) {
    double c = zxv_char_code(value, i);
    if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) {
      return 0;
    }
  }
  return 1;
}

static zx_value prepare(zx_value options, zx_value sign) {
  zx_value account = get(options, "accountId"), app = get(options, "appId");
  zx_value device = get(options, "deviceId"), nonce = get(options, "nonce");
  zx_value expiry = get(options, "expiresAt");
  double seconds = zxv_as_number(expiry);
  if (!hex(account, 64) || !hex(device, 64) || !hex(nonce, 64) ||
      !zxv_truth(zxv_call1(namespace_check, app)) || !zxv_is_number(expiry) ||
      seconds <= 0 || seconds > 9007199254740991.0 || floor(seconds) != seconds) {
    return zxv_undefined();
  }
  zx_value lines = zxv_list(zxv_string("mesh-device-revocation-v1"), account, app,
                            device, nonce, zxv_to_string(expiry), zxv_string(""));
  zx_value signature = zxv_call1(sign, zxv_method1(lines, "join", zxv_string("\n")));
  if (!hex(signature, 4840)) {
    return zxv_undefined();
  }
  return zxv_json_stringify(zxv_record("app_id", app, "device_key_id", device, "nonce",
                                       nonce, "expires_at", expiry, "signature",
                                       signature));
}

zx_value buildDeviceRevocationBody(zx_value options, zx_value sign);

static void zx_module_init(void) {
  zxv_declared_public();
  namespace_check = zxv_import("./authorization.ts", "namespace");
  zxv_export("buildDeviceRevocationBody", zxv_callback(prepare));
}
