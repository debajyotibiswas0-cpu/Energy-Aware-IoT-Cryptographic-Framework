#include "state_derivation.h"

#include <string.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

static int derive(
    const uint8_t seed_i[32],
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *output,
    size_t output_len)
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == NULL || seed_i == NULL ||
        (salt == NULL && salt_len != 0) ||
        info == NULL || output == NULL) {
        return -1;
    }

    return mbedtls_hkdf(
        md,
        salt, salt_len,
        seed_i, 32,
        info, info_len,
        output, output_len
    );
}

static int derive_device_label(
    const uint8_t seed_i[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *label,
    uint8_t *output,
    size_t output_len)
{
    uint8_t info[192];
    const char domain[] = "IV-A/";
    size_t id_len = strlen(device_id);
    size_t label_len = strlen(label);
    size_t offset = 0;

    if (id_len == 0 ||
        sizeof(domain) - 1 + id_len + 1 + label_len >
            sizeof(info)) {
        return -1;
    }

    memcpy(info + offset, domain, sizeof(domain) - 1);
    offset += sizeof(domain) - 1;

    memcpy(info + offset, device_id, id_len);
    offset += id_len;

    info[offset++] = '/';

    memcpy(info + offset, label, label_len);
    offset += label_len;

    int rc = derive(
        seed_i, t_sess, 32,
        info, offset, output, output_len
    );

    mbedtls_platform_zeroize(info, sizeof(info));
    return rc;
}

int iv_a_derive_operational_secrets(
    const uint8_t seed_i[32],
    const uint8_t t_sess[32],
    const char *device_id,
    iv_a_operational_secrets_t *secrets)
{
    if (seed_i == NULL || t_sess == NULL ||
        device_id == NULL || device_id[0] == '\0' ||
        secrets == NULL) {
        return -1;
    }

    mbedtls_platform_zeroize(secrets, sizeof(*secrets));

    static const uint8_t condition_info[] = "CONDITION";
    static const uint8_t white_info[] = "WHITE";
    static const uint8_t aux_label[] = "AUX-INIT";
    uint8_t aux_info[32 + 64 + sizeof(aux_label) - 1];
    size_t id_len = strlen(device_id);
    size_t aux_info_len = 0;

    if (id_len == 0 || id_len > 64) {
        iv_a_operational_secrets_clear(secrets);
        return -1;
    }

    memcpy(aux_info, t_sess, 32);
    aux_info_len = 32;
    memcpy(aux_info + aux_info_len, device_id, id_len);
    aux_info_len += id_len;
    memcpy(aux_info + aux_info_len, aux_label, sizeof(aux_label) - 1);
    aux_info_len += sizeof(aux_label) - 1;

    int ivc_rc =
        derive(seed_i, NULL, 0,
               condition_info, sizeof(condition_info) - 1,
               secrets->k_cond, sizeof(secrets->k_cond)) ||
        derive(seed_i, NULL, 0,
               white_info, sizeof(white_info) - 1,
               secrets->k_white, sizeof(secrets->k_white)) ||
        derive(seed_i, NULL, 0,
               aux_info, aux_info_len,
               secrets->s_aux, sizeof(secrets->s_aux));

    mbedtls_platform_zeroize(aux_info, sizeof(aux_info));

    if (ivc_rc != 0 ||
        derive_device_label(seed_i, t_sess, device_id,
                            "RESYNC-CHANNEL", secrets->k_sync,
                            sizeof(secrets->k_sync)) != 0 ||
        derive_device_label(seed_i, t_sess, device_id,
                            "DRBG-NONCE", secrets->n_drbg,
                            sizeof(secrets->n_drbg)) != 0 ||
        derive_device_label(seed_i, t_sess, device_id,
                            "DRBG-PERSONAL", secrets->pers_i,
                            sizeof(secrets->pers_i)) != 0) {
        iv_a_operational_secrets_clear(secrets);
        return -1;
    }

    return 0;
}

void iv_a_operational_secrets_clear(
    iv_a_operational_secrets_t *secrets)
{
    if (secrets == NULL) {
        return;
    }

    mbedtls_platform_zeroize(secrets, sizeof(*secrets));
}
