#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <inttypes.h>

#include "esp_err.h"
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_random.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/md.h"

#include "iv_a_kdf.h"
#include "iv_a_registration.h"
#include "rekey.h"
#include "initialization.h"
#include "experiment_nvs_namespace.h"

static const char *TAG = "IV_A_INIT";
static const char *NVS_NAMESPACE = IV_A_ACTIVE_NVS_NAMESPACE;
#define IV_A_MAX_SAFE_JSON_INTEGER 9007199254740991ULL

esp_err_t iv_a_advance_counter(const char *name, uint64_t *value)
{
    if (name == NULL || value == NULL || strlen(name) > 15) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS open failed: %s", esp_err_to_name(err));
        return err;
    }

    uint64_t current = 0;
    err = nvs_get_u64(handle, name, &current);

    if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(handle);
        ESP_LOGE(TAG, "Counter read failed (%s): %s",
                 name, esp_err_to_name(err));
        return err;
    }

    if (current >= IV_A_MAX_SAFE_JSON_INTEGER) {
        nvs_close(handle);
        ESP_LOGE(TAG, "Counter reached safe JSON integer limit: %s", name);
        return ESP_ERR_INVALID_STATE;
    }

    uint64_t next = current + 1;

    err = nvs_set_u64(handle, name, next);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Counter commit failed (%s): %s",
                 name, esp_err_to_name(err));
        return err;
    }

    *value = next;
    ESP_LOGI(TAG, "Persistent counter %s = %" PRIu64, name, next);
    return ESP_OK;
}

esp_err_t iv_a_initialize(uint64_t *boot_counter)
{
    if (boot_counter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    /*
     * Advance only the boot/session initialization counter here.
     * Synchronization and rekey counters advance only when their
     * corresponding authenticated protocol operations occur.
     */
    esp_err_t err = iv_a_advance_counter("boot_ctr", boot_counter);
    if (err != ESP_OK) return err;

    ESP_LOGI(TAG, "IV-A persistent initialization completed");
    return ESP_OK;
}

#define IV_A_TX_BLOCK_SIZE 1024ULL

esp_err_t iv_a_reserve_tx_sequence_block(
    uint64_t *first_sequence,
    uint64_t *exclusive_limit)
{
    if (first_sequence == NULL || exclusive_limit == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Sequence NVS open failed: %s",
                 esp_err_to_name(err));
        return err;
    }

    uint64_t previous_limit = 0;
    err = nvs_get_u64(handle, "tx_reserved", &previous_limit);

    uint64_t first;

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        first = 0;
    } else if (err == ESP_OK) {
        if (previous_limit >= IV_A_MAX_SAFE_JSON_INTEGER) {
            nvs_close(handle);
            return ESP_ERR_INVALID_STATE;
        }
        first = previous_limit + 1;
    } else {
        nvs_close(handle);
        return err;
    }

    if (first > IV_A_MAX_SAFE_JSON_INTEGER -
                (IV_A_TX_BLOCK_SIZE - 1ULL)) {
        nvs_close(handle);
        return ESP_ERR_INVALID_STATE;
    }

    uint64_t last = first + IV_A_TX_BLOCK_SIZE - 1ULL;

    err = nvs_set_u64(handle, "tx_reserved", last);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Sequence reservation commit failed: %s",
                 esp_err_to_name(err));
        return err;
    }

    *first_sequence = first;
    *exclusive_limit = last + 1ULL;

    ESP_LOGI(TAG, "Reserved TX sequence block: %llu-%llu",
             (unsigned long long)first,
             (unsigned long long)last);

    return ESP_OK;
}


/*
 * IV-A persistent protocol counters.
 *
 * These counters are independent of boot_ctr and tx_reserved.
 * They are incremented and committed to NVS before use.
 * Never reset them during session establishment or reconnection.
 */
esp_err_t iv_a_advance_init_counter(uint64_t *counter)
{
    return iv_a_advance_counter("init_ctr", counter);
}

esp_err_t iv_a_advance_session_counter(uint64_t *counter)
{
    return iv_a_advance_counter("sess_ctr", counter);
}


/*
 * Pending registration is stored as one NVS blob so the counter,
 * nonce and ciphertext are committed together.
 */

#define IV_A_PENDING_REG_CIPHERTEXT_MIN 38U
#define IV_A_PENDING_REG_CIPHERTEXT_MAX_VALID 101U

static bool iv_a_pending_registration_valid(
    const iv_a_pending_registration_t *pending)
{
    return pending != NULL &&
           pending->version == IV_A_PENDING_REG_VERSION &&
           pending->device_counter >= 1 &&
           pending->device_counter <= IV_A_MAX_SAFE_JSON_INTEGER &&
           pending->ciphertext_length >=
               IV_A_PENDING_REG_CIPHERTEXT_MIN &&
           pending->ciphertext_length <=
               IV_A_PENDING_REG_CIPHERTEXT_MAX_VALID &&
           pending->ciphertext_length <=
               IV_A_PENDING_REG_CIPHERTEXT_MAX;
}

esp_err_t iv_a_save_pending_registration(
    const iv_a_pending_registration_t *pending)
{
    if (!iv_a_pending_registration_valid(pending)) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;

    uint64_t init_counter = 0;
    err = nvs_get_u64(handle, "init_ctr", &init_counter);

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK && init_counter != pending->device_counter) {
        err = ESP_ERR_INVALID_STATE;
    }

    /*
     * Never replace an existing pending request. Its nonce and
     * ciphertext must remain identical until authenticated M_ack.
     */
    if (err == ESP_OK) {
        size_t existing_size = 0;
        esp_err_t existing_err = nvs_get_blob(
            handle, "pending_reg", NULL, &existing_size);

        if (existing_err == ESP_OK) {
            err = ESP_ERR_INVALID_STATE;
        } else if (existing_err != ESP_ERR_NVS_NOT_FOUND) {
            err = existing_err;
        }
    }

    if (err == ESP_OK) {
        err = nvs_set_blob(
            handle, "pending_reg", pending, sizeof(*pending));
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}

esp_err_t iv_a_load_pending_registration(
    iv_a_pending_registration_t *pending)
{
    if (pending == NULL) return ESP_ERR_INVALID_ARG;

    memset(pending, 0, sizeof(*pending));

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) return err;

    size_t required_size = 0;
    err = nvs_get_blob(handle, "pending_reg", NULL, &required_size);

    if (err == ESP_OK && required_size != sizeof(*pending)) {
        err = ESP_ERR_INVALID_SIZE;
    }

    if (err == ESP_OK) {
        size_t actual_size = sizeof(*pending);
        err = nvs_get_blob(
            handle, "pending_reg", pending, &actual_size);

        if (err == ESP_OK && actual_size != sizeof(*pending)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }

    if (err == ESP_OK) {
        uint64_t init_counter = 0;
        err = nvs_get_u64(handle, "init_ctr", &init_counter);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_ERR_INVALID_STATE;
        }

        if (err == ESP_OK &&
            (!iv_a_pending_registration_valid(pending) ||
             pending->device_counter != init_counter)) {
            err = ESP_ERR_INVALID_STATE;
        }
    }

    nvs_close(handle);

    if (err != ESP_OK) {
        memset(pending, 0, sizeof(*pending));
    }

    return err;
}

esp_err_t iv_a_clear_pending_registration(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;

    err = nvs_erase_key(handle, "pending_reg");
    if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}

/*
 * Commit authenticated registration completion using
 * ordered, recoverable persistent transitions:
 *
 * 1. Validate pending registration and initialization counter.
 * 2. Persist session_due.
 * 3. Persist the assigned session counter.
 * 4. Retire the completed registration journal.
 *
 * Each persistence stage is recoverable after interruption.
 */
esp_err_t iv_a_complete_pending_registration(uint64_t *session_counter)
{
    if (session_counter == NULL) return ESP_ERR_INVALID_ARG;

    *session_counter = 0;

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;

    iv_a_pending_registration_t pending;
    memset(&pending, 0, sizeof(pending));

    uint64_t current_session_counter = 0;
    uint64_t current_init_counter = 0;

    size_t pending_size = 0;
    err = nvs_get_blob(handle, "pending_reg", NULL, &pending_size);

    if (err == ESP_OK && pending_size != sizeof(pending)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        size_t actual_size = sizeof(pending);
        err = nvs_get_blob(
            handle, "pending_reg", &pending, &actual_size);

        if (err == ESP_OK && actual_size != sizeof(pending)) {
            err = ESP_ERR_INVALID_STATE;
        }
    }

    if (err == ESP_OK &&
        !iv_a_pending_registration_valid(&pending)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        err = nvs_get_u64(handle, "init_ctr", &current_init_counter);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_ERR_INVALID_STATE;
        }
    }

    if (err == ESP_OK &&
        pending.device_counter != current_init_counter) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        err = nvs_get_u64(
            handle, "sess_ctr", &current_session_counter);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            current_session_counter = 0;
            err = ESP_OK;
        }
    }

    if (err == ESP_OK &&
        current_session_counter >= IV_A_MAX_SAFE_JSON_INTEGER) {
        err = ESP_ERR_INVALID_STATE;
    }

    /*
     * A previous authenticated registration transition must
     * be reconciled before another transition is created.
     */
    if (err == ESP_OK) {
        uint64_t existing_due = 0;

        esp_err_t due_status = nvs_get_u64(
            handle, "session_due", &existing_due);

        if (due_status == ESP_OK) {
            err = ESP_ERR_INVALID_STATE;
        } else if (due_status != ESP_ERR_NVS_NOT_FOUND) {
            err = due_status;
        }
    }

    uint64_t next_session_counter = current_session_counter + 1;

    /*
     * Persist the session transition in recoverable stages.
     *
     * If power fails after authenticated M_ack, the next boot
     * can recover the assigned session counter from session_due
     * without sending a new M_reg.
     */
    /* Persist authenticated session-transition intent first. */
    if (err == ESP_OK) {
        err = nvs_set_u64(
            handle, "session_due", next_session_counter);
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    /* Advance the assigned session counter durably. */
    if (err == ESP_OK) {
        err = nvs_set_u64(
            handle, "sess_ctr", next_session_counter);
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    /* Retire registration only after both values are durable. */
    if (err == ESP_OK) {
        err = nvs_erase_key(handle, "pending_reg");
        if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    memset(&pending, 0, sizeof(pending));

    if (err == ESP_OK) {
        *session_counter = next_session_counter;
        ESP_LOGI(TAG,
                 "Registration transition completed; sess_ctr=%" PRIu64,
                 next_session_counter);
    }

    return err;
}


/*
 * Read the session counter assigned after authenticated M_ack.
 * ESP_ERR_NVS_NOT_FOUND means there is no pending session transition.
 */
esp_err_t iv_a_load_session_due(uint64_t *session_counter)
{
    if (session_counter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    *session_counter = 0;

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        return err;
    }

    uint64_t due = 0;
    uint64_t current = 0;

    err = nvs_get_u64(handle, "session_due", &due);

    if (err == ESP_OK &&
        (due == 0 || due > IV_A_MAX_SAFE_JSON_INTEGER)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        err = nvs_get_u64(handle, "sess_ctr", &current);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            current = 0;
            err = ESP_OK;
        }
    }

    if (err == ESP_OK &&
        current != due &&
        current != due - 1ULL) {
        err = ESP_ERR_INVALID_STATE;
    }

    /*
     * Recover an interruption after session_due became durable
     * but before sess_ctr was committed.
     */
    /*
     * Validate the registration journal before advancing
     * sess_ctr or retiring pending_reg.
     *
     * A missing journal is acceptable only when sess_ctr
     * already equals the durable session_due marker.
     */
    if (err == ESP_OK) {
        iv_a_pending_registration_t registration = {0};
        size_t registration_size = sizeof(registration);

        esp_err_t registration_status = nvs_get_blob(
            handle,
            "pending_reg",
            &registration,
            &registration_size);

        if (registration_status == ESP_OK) {
            uint64_t init_counter = 0;

            if (registration_size != sizeof(registration) ||
                !iv_a_pending_registration_valid(&registration)) {
                err = ESP_ERR_INVALID_STATE;
            }

            if (err == ESP_OK) {
                err = nvs_get_u64(
                    handle, "init_ctr", &init_counter);

                if (err == ESP_ERR_NVS_NOT_FOUND) {
                    err = ESP_ERR_INVALID_STATE;
                }
            }

            if (err == ESP_OK &&
                registration.device_counter != init_counter) {
                err = ESP_ERR_INVALID_STATE;
            }

        } else if (registration_status != ESP_ERR_NVS_NOT_FOUND) {
            err = registration_status;
        }

        /*
         * Without a registration journal, an unfinished
         * session-counter advancement cannot be authorized.
         */
        if (err == ESP_OK &&
            registration_status == ESP_ERR_NVS_NOT_FOUND) {

            uint64_t persisted_counter = 0;
            uint64_t persisted_due = 0;

            err = nvs_get_u64(
                handle, "sess_ctr", &persisted_counter);

            if (err == ESP_ERR_NVS_NOT_FOUND) {
                err = ESP_ERR_INVALID_STATE;
            }

            if (err == ESP_OK) {
                err = nvs_get_u64(
                    handle, "session_due", &persisted_due);

                if (err == ESP_ERR_NVS_NOT_FOUND) {
                    err = ESP_ERR_INVALID_STATE;
                }
            }

            if (err == ESP_OK &&
                persisted_counter != persisted_due) {
                err = ESP_ERR_INVALID_STATE;
            }
        }

        mbedtls_platform_zeroize(
            &registration, sizeof(registration));
    }

    if (err == ESP_OK && current != due) {
        err = nvs_set_u64(handle, "sess_ctr", due);

        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    }

    /*
     * Registration has already been authenticated before
     * session_due was created. Retire its obsolete request.
     */
    if (err == ESP_OK) {
        err = nvs_erase_key(handle, "pending_reg");

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        } else if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    }

    nvs_close(handle);

    if (err == ESP_OK) {
        *session_counter = due;
    }

    return err;
}

/*
 * Call only after M_res has been authenticated, the X25519
 * exchange and transcript have been verified, and bootstrap
 * outputs have been successfully derived and persisted.
 */
esp_err_t iv_a_clear_session_due(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        return err;
    }

    err = nvs_erase_key(handle, "session_due");

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}


/* ---------- IV-A Subsection A persistent session state ---------- */

#define IV_A_PENDING_SESSION_CIPHERTEXT_MIN 32U
#define IV_A_PENDING_SESSION_REQUEST_MIN 16U
#define IV_A_BOOTSTRAP_KEY "bootstrap"
/*
 * Two-slot checkpoint journal. The legacy key is retained as slot A so
 * existing persisted checkpoints remain readable during migration.
 */
#define IV_E_PARTIAL_REKEY_CHECKPOINT_KEY "pr_checkpoint"
#define IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A "pr_ckpt_a"
#define IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B "pr_ckpt_b"
#define IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE "pr_ckpt_act"
#define IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A 1U
#define IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B 2U

static bool iv_a_pending_session_valid(
    const iv_a_pending_session_t *p)
{
    return p != NULL &&
           p->version == IV_A_PENDING_SESSION_VERSION &&
           p->device_session_counter > 0 &&
           p->device_session_counter <= IV_A_MAX_SAFE_JSON_INTEGER &&
           p->private_key_ciphertext_length >=
               IV_A_PENDING_SESSION_CIPHERTEXT_MIN &&
           p->private_key_ciphertext_length <=
               IV_A_PENDING_SESSION_CIPHERTEXT_MAX &&
           p->request_ciphertext_length >=
               IV_A_PENDING_SESSION_REQUEST_MIN &&
           p->request_ciphertext_length <=
               IV_A_PENDING_SESSION_REQUEST_MAX;
}

esp_err_t iv_a_commit_pending_session(
    const iv_a_pending_session_t *pending)
{
    if (!iv_a_pending_session_valid(pending)) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;

    uint64_t current_session_counter = 0;
    uint64_t current_init_counter = 0;
    uint64_t current_session_due = 0;

    /*
     * Registration completion has already assigned this session counter.
     * Do not increment sess_ctr again when persisting M_req.
     */
    err = nvs_get_u64(handle, "sess_ctr", &current_session_counter);

    if (err == ESP_OK) {
        err = nvs_get_u64(handle, "session_due", &current_session_due);
    }

    if (err == ESP_OK) {
        err = nvs_get_u64(handle, "init_ctr", &current_init_counter);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_ERR_INVALID_STATE;
        }
    }

    if (err == ESP_OK &&
        (pending->device_session_counter != current_session_counter ||
         pending->device_session_counter != current_session_due ||
         pending->device_session_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
         current_init_counter == 0)) {
        err = ESP_ERR_INVALID_STATE;
    }

    /* Do not overwrite a request that may already have reached the server. */
    if (err == ESP_OK) {
        size_t existing_size = 0;
        esp_err_t existing = nvs_get_blob(
            handle, "pending_sess", NULL, &existing_size);
        if (existing == ESP_OK) {
            err = ESP_ERR_INVALID_STATE;
        } else if (existing != ESP_ERR_NVS_NOT_FOUND) {
            err = existing;
        }
    }

    if (err == ESP_OK) {
        err = nvs_set_blob(
            handle, "pending_sess", pending, sizeof(*pending));
    }
    /*
     * sess_ctr and session_due were already validated.
     * Persist only the new pending session request here.
     */
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}

esp_err_t iv_a_load_pending_session(
    iv_a_pending_session_t *pending)
{
    if (pending == NULL) return ESP_ERR_INVALID_ARG;
    memset(pending, 0, sizeof(*pending));

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) return err;

    size_t size = 0;
    err = nvs_get_blob(handle, "pending_sess", NULL, &size);

    if (err == ESP_OK && size != sizeof(*pending)) {
        err = ESP_ERR_INVALID_SIZE;
    }
    if (err == ESP_OK) {
        size_t actual = sizeof(*pending);
        err = nvs_get_blob(handle, "pending_sess", pending, &actual);
        if (err == ESP_OK && actual != sizeof(*pending)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }

    if (err == ESP_OK && !iv_a_pending_session_valid(pending)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        uint64_t due = 0;
        uint64_t stored_session_counter = 0;

        /*
         * The pending session record exists and has passed
         * structural validation.
         *
         * Missing transition metadata is therefore an
         * inconsistent persistent state, not an absent
         * pending session.
         */
        err = nvs_get_u64(handle, "session_due", &due);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGE(TAG,
                     "Pending session exists without session_due");

            err = ESP_ERR_INVALID_STATE;
        }

        if (err == ESP_OK) {
            err = nvs_get_u64(
                handle, "sess_ctr", &stored_session_counter);

            if (err == ESP_ERR_NVS_NOT_FOUND) {
                ESP_LOGE(TAG,
                         "Pending session exists without sess_ctr");

                err = ESP_ERR_INVALID_STATE;
            }
        }

        if (err == ESP_OK &&
            (due == 0 ||
             due > IV_A_MAX_SAFE_JSON_INTEGER ||
             stored_session_counter == 0 ||
             stored_session_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
             due != pending->device_session_counter ||
             stored_session_counter != pending->device_session_counter)) {

            ESP_LOGE(TAG,
                     "Pending session transition counters are inconsistent");

            err = ESP_ERR_INVALID_STATE;
        }
    }

    nvs_close(handle);
    if (err != ESP_OK) {
        memset(pending, 0, sizeof(*pending));
    }
    return err;
}


static int iv_a_bootstrap_make_aad(
    const char *device_id,
    const char *center_id,
    uint64_t counter,
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE],
    size_t *aad_length)
{
    return iv_a_registration_aad(
        device_id, center_id, "BOOTSTRAP-STORAGE",
        counter, 0, aad, IV_A_REG_MAX_AAD_SIZE, aad_length);
}

esp_err_t iv_a_commit_bootstrap(
    const iv_a_bootstrap_record_t *record,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id)
{
    if (record == NULL || master_key == NULL ||
        device_id == NULL || center_id == NULL ||
        record->version != IV_A_BOOTSTRAP_VERSION ||
        record->device_session_counter == 0 ||
        record->center_session_counter == 0 ||
        record->device_session_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
        record->center_session_counter > IV_A_MAX_SAFE_JSON_INTEGER) {
        return ESP_ERR_INVALID_ARG;
    }

    iv_a_bootstrap_envelope_t envelope = {0};
    uint8_t storage_key[32] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0;
    size_t ciphertext_length = 0;

    envelope.version = IV_A_BOOTSTRAP_ENVELOPE_VERSION;
    envelope.device_session_counter = record->device_session_counter;
    esp_fill_random(envelope.nonce, sizeof(envelope.nonce));

    int crypto_rc = iv_a_derive_bootstrap_storage_key(
        master_key, device_id, storage_key);

    if (crypto_rc == 0) {
        crypto_rc = iv_a_bootstrap_make_aad(
            device_id, center_id,
            envelope.device_session_counter, aad, &aad_length);
    }

    if (crypto_rc == 0) {
        crypto_rc = iv_a_registration_encrypt(
            storage_key, envelope.nonce,
            aad, aad_length,
            (const uint8_t *)record, sizeof(*record),
            envelope.ciphertext, sizeof(envelope.ciphertext),
            &ciphertext_length);
    }

    if (crypto_rc != 0 ||
        ciphertext_length > UINT16_MAX) {
        mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
        mbedtls_platform_zeroize(aad, sizeof(aad));
        mbedtls_platform_zeroize(&envelope, sizeof(envelope));
        return ESP_FAIL;
    }

    envelope.ciphertext_length = (uint16_t)ciphertext_length;

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) goto cleanup;

    uint64_t due = 0;
    uint64_t stored_session_counter = 0;

    err = nvs_get_u64(handle, "session_due", &due);
    if (err == ESP_OK) {
        err = nvs_get_u64(handle, "sess_ctr", &stored_session_counter);
    }

    if (err == ESP_OK &&
        (due != record->device_session_counter ||
         stored_session_counter != record->device_session_counter)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK) {
        err = nvs_set_blob(
            handle, IV_A_BOOTSTRAP_KEY,
            &envelope, sizeof(envelope));
    }
    /*
     * Persist the authenticated replacement bootstrap before
     * retiring any previous-session recovery records.
     */
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    /*
     * Retire obsolete IV-E state while retaining session_due
     * and pending_sess as recovery markers.
     *
     * Every successful cleanup operation is committed separately.
     * Missing records are accepted for idempotent cleanup.
     */
    const char *obsolete_keys[] = {
        IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B,
        IV_E_PARTIAL_REKEY_CHECKPOINT_KEY,
        "pending_pr"
    };

    for (size_t i = 0;
         err == ESP_OK &&
         i < sizeof(obsolete_keys) / sizeof(obsolete_keys[0]);
         ++i) {

        err = nvs_erase_key(handle, obsolete_keys[i]);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }

        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    }

    /*
     * Retire the completed session request only after
     * previous-session recovery records are removed.
     */
    if (err == ESP_OK) {
        err = nvs_erase_key(handle, "pending_sess");

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    /*
     * Remove the persistent transition marker last.
     */
    if (err == ESP_OK) {
        err = nvs_erase_key(handle, "session_due");

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);

cleanup:
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(&envelope, sizeof(envelope));
    return err;
}

static esp_err_t iv_a_load_bootstrap_internal(
    iv_a_bootstrap_record_t *record,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id,
    bool cleanup_recovery)
{
    if (record == NULL || master_key == NULL ||
        device_id == NULL || center_id == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    memset(record, 0, sizeof(*record));

    iv_a_bootstrap_envelope_t envelope = {0};
    uint8_t storage_key[32] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0;
    size_t plaintext_length = 0;

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) goto cleanup;

    size_t size = 0;
    err = nvs_get_blob(handle, IV_A_BOOTSTRAP_KEY, NULL, &size);

    if (err == ESP_OK && size != sizeof(envelope)) {
        err = ESP_ERR_INVALID_SIZE;
    }
    if (err == ESP_OK) {
        size_t actual = sizeof(envelope);
        err = nvs_get_blob(
            handle, IV_A_BOOTSTRAP_KEY, &envelope, &actual);
        if (err == ESP_OK && actual != sizeof(envelope)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }

    /*
     * A committed bootstrap must agree with the persistent session counter.
     * Normal loading requires completed transition cleanup.
     * Recovery loading requires matching durable transition intent.
     */
    if (err == ESP_OK) {
        uint64_t stored_session_counter = 0;
        esp_err_t counter_err = nvs_get_u64(
            handle, "sess_ctr", &stored_session_counter);

        if (counter_err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_ERR_INVALID_STATE;
        } else if (counter_err != ESP_OK) {
            err = counter_err;
        } else if (stored_session_counter !=
                   envelope.device_session_counter) {

            /*
             * An older bootstrap cannot activate operational
             * state during an authenticated session renewal.
             */
            if (cleanup_recovery &&
                envelope.device_session_counter > 0 &&
                envelope.device_session_counter <
                    stored_session_counter) {
                err = ESP_ERR_NVS_NOT_FOUND;
            } else {
                err = ESP_ERR_INVALID_STATE;
            }
        }
    }

    if (err == ESP_OK) {
        uint64_t session_due = 0;
        esp_err_t due_err = nvs_get_u64(
            handle, "session_due", &session_due);

        if (cleanup_recovery) {
            if (due_err != ESP_OK) {
                err = due_err;
            } else if (session_due !=
                       envelope.device_session_counter) {
                err = ESP_ERR_INVALID_STATE;
            }
        } else {
            if (due_err == ESP_OK) {
                err = ESP_ERR_INVALID_STATE;
            } else if (due_err != ESP_ERR_NVS_NOT_FOUND) {
                err = due_err;
            }
        }
    }

    if (err == ESP_OK && !cleanup_recovery) {
        size_t pending_size = 0;
        esp_err_t pending_err = nvs_get_blob(
            handle, "pending_sess", NULL, &pending_size);

        if (pending_err == ESP_OK) {
            err = ESP_ERR_INVALID_STATE;
        } else if (pending_err != ESP_ERR_NVS_NOT_FOUND) {
            err = pending_err;
        }
    }

    nvs_close(handle);

    if (err != ESP_OK) goto cleanup;

    if (envelope.version != IV_A_BOOTSTRAP_ENVELOPE_VERSION ||
        envelope.device_session_counter == 0 ||
        envelope.device_session_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
        envelope.ciphertext_length !=
            sizeof(*record) + IV_A_BOOTSTRAP_TAG_SIZE) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    if (iv_a_derive_bootstrap_storage_key(
            master_key, device_id, storage_key) != 0 ||
        iv_a_bootstrap_make_aad(
            device_id, center_id,
            envelope.device_session_counter, aad, &aad_length) != 0) {
        err = ESP_FAIL;
        goto cleanup;
    }

    if (iv_a_registration_decrypt(
            storage_key, envelope.nonce,
            aad, aad_length,
            envelope.ciphertext, envelope.ciphertext_length,
            (uint8_t *)record, sizeof(*record),
            &plaintext_length) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    if (plaintext_length != sizeof(*record) ||
        record->version != IV_A_BOOTSTRAP_VERSION ||
        record->device_session_counter !=
            envelope.device_session_counter ||
        record->device_session_counter == 0 ||
        record->center_session_counter == 0 ||
        record->center_session_counter > IV_A_MAX_SAFE_JSON_INTEGER) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    err = ESP_OK;

cleanup:
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(&envelope, sizeof(envelope));

    if (err != ESP_OK) {
        mbedtls_platform_zeroize(record, sizeof(*record));
    }
    return err;
}



esp_err_t iv_a_load_bootstrap(
    iv_a_bootstrap_record_t *record,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id)
{
    return iv_a_load_bootstrap_internal(
        record,
        master_key,
        device_id,
        center_id,
        false);
}


/*
 * Resume cleanup only after authenticating the replacement
 * bootstrap bound to the current persistent session.
 *
 * This function does not activate operational state.
 */
esp_err_t iv_a_resume_bootstrap_cleanup(
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id)
{
    if (master_key == NULL ||
        device_id == NULL ||
        center_id == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    uint64_t due = 0;

    esp_err_t err = iv_a_load_session_due(&due);

    if (err != ESP_OK) {
        return err;
    }

    iv_a_bootstrap_record_t record = {0};

    err = iv_a_load_bootstrap_internal(
        &record,
        master_key,
        device_id,
        center_id,
        true);

    if (err == ESP_OK &&
        record.device_session_counter != due) {
        err = ESP_ERR_INVALID_STATE;
    }

    /*
     * Reuse authenticated bootstrap persistence and
     * idempotent staged cleanup.
     */
    if (err == ESP_OK) {
        err = iv_a_commit_bootstrap(
            &record,
            master_key,
            device_id,
            center_id);
    }

    mbedtls_platform_zeroize(
        &record, sizeof(record));

    return err;
}


/* ---------- IV-E persistent pending partial-rekey request ---------- */

#define IV_A_PENDING_REKEY_KEY "pending_pr"
#define IV_A_PENDING_REKEY_MIN_REQUEST 1U

static bool iv_a_whitening_probability_valid(float probability)
{
    /*
     * Only the three runtime-supported whitening configurations
     * may be persisted or restored.
     */
    return probability == 0.0f ||
           probability == 0.5f ||
           probability == 1.0f;
}

static bool iv_a_pending_rekey_valid(
    const iv_a_pending_rekey_t *p)
{
    if (p == NULL ||
        p->version != IV_A_PENDING_REKEY_VERSION ||
        !iv_a_whitening_probability_valid(
            p->whitening_probability) ||
        p->device_counter == 0U ||
        p->device_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
        p->minimum_coordinator_counter > IV_A_MAX_SAFE_JSON_INTEGER ||
        p->request_length < IV_A_PENDING_REKEY_MIN_REQUEST ||
        p->request_length > IV_A_PENDING_REKEY_REQUEST_MAX ||
        (p->phase != IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING &&
         p->phase != IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) ||
        p->response_length > IV_A_PENDING_REKEY_RESPONSE_MAX ||
        p->accepted_coordinator_counter > IV_A_MAX_SAFE_JSON_INTEGER) {
        return false;
    }

    if (p->phase == IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING &&
        (p->response_length != 0U ||
         p->accepted_coordinator_counter != 0U)) {
        return false;
    }

    if (p->phase == IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED &&
        (p->response_length == 0U ||
         p->accepted_coordinator_counter <=
             p->minimum_coordinator_counter)) {
        return false;
    }

    size_t id_length = strnlen(
        p->device_id, IV_A_PENDING_REKEY_DEVICE_ID_MAX + 1U);

    return id_length > 0U &&
           id_length <= IV_A_PENDING_REKEY_DEVICE_ID_MAX;
}

esp_err_t iv_a_save_pending_rekey(
    const iv_a_pending_rekey_t *pending)
{
    if (!iv_a_pending_rekey_valid(pending)) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }

    /* Never replace a request that may already have reached the controller. */
    size_t existing_size = 0U;
    err = nvs_get_blob(
        handle, IV_A_PENDING_REKEY_KEY, NULL, &existing_size);

    if (err == ESP_OK) {
        err = ESP_ERR_INVALID_STATE;
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    }

    if (err == ESP_OK) {
        err = nvs_set_blob(
            handle, IV_A_PENDING_REKEY_KEY,
            pending, sizeof(*pending));
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}

esp_err_t iv_a_load_pending_rekey(
    iv_a_pending_rekey_t *pending)
{
    if (pending == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    memset(pending, 0, sizeof(*pending));

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) {
        return err;
    }

    size_t stored_size = 0U;
    err = nvs_get_blob(
        handle, IV_A_PENDING_REKEY_KEY, NULL, &stored_size);

    if (err == ESP_OK && stored_size != sizeof(*pending)) {
        err = ESP_ERR_INVALID_SIZE;
    }

    if (err == ESP_OK) {
        size_t actual_size = sizeof(*pending);
        err = nvs_get_blob(
            handle, IV_A_PENDING_REKEY_KEY,
            pending, &actual_size);

        if (err == ESP_OK && actual_size != sizeof(*pending)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }

    nvs_close(handle);

    if (err == ESP_OK && !iv_a_pending_rekey_valid(pending)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err != ESP_OK) {
        mbedtls_platform_zeroize(pending, sizeof(*pending));
    }

    return err;
}


/*
 * Persist an authenticated response without permitting replacement of
 * the original request. Repeating the same response is idempotent.
 */
esp_err_t iv_a_update_pending_rekey_response(
    const iv_a_pending_rekey_t *pending)
{
    if (!iv_a_pending_rekey_valid(pending) ||
        pending->phase !=
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED ||
        pending->response_length == 0U ||
        pending->accepted_coordinator_counter <=
            pending->minimum_coordinator_counter) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }

    iv_a_pending_rekey_t current;
    memset(&current, 0, sizeof(current));

    size_t stored_size = 0U;
    err = nvs_get_blob(
        handle, IV_A_PENDING_REKEY_KEY, NULL, &stored_size);

    if (err == ESP_OK && stored_size != sizeof(current)) {
        err = ESP_ERR_INVALID_SIZE;
    }

    if (err == ESP_OK) {
        size_t actual_size = sizeof(current);
        err = nvs_get_blob(
            handle, IV_A_PENDING_REKEY_KEY,
            &current, &actual_size);

        if (err == ESP_OK && actual_size != sizeof(current)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }

    if (err == ESP_OK &&
        (!iv_a_pending_rekey_valid(&current) ||
         current.version != pending->version ||
         current.device_counter != pending->device_counter ||
         current.minimum_coordinator_counter !=
             pending->minimum_coordinator_counter ||
         current.whitening_probability !=
             pending->whitening_probability ||
         memcmp(current.nonce_device, pending->nonce_device, 12U) != 0 ||
         memcmp(current.session_binding_hash,
                pending->session_binding_hash, 32U) != 0 ||
         strcmp(current.device_id, pending->device_id) != 0 ||
         current.request_length != pending->request_length ||
         memcmp(current.request, pending->request,
                current.request_length) != 0)) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK &&
        current.phase ==
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        if (current.accepted_coordinator_counter !=
                pending->accepted_coordinator_counter ||
            current.response_length != pending->response_length ||
            memcmp(current.response, pending->response,
                   current.response_length) != 0) {
            err = ESP_ERR_INVALID_STATE;
        }
        /* An identical previously persisted response is a safe retry. */
    } else if (err == ESP_OK &&
               current.phase ==
                   IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {
        current.phase = pending->phase;
        current.accepted_coordinator_counter =
            pending->accepted_coordinator_counter;
        current.response_length = pending->response_length;
        memcpy(current.response, pending->response,
               pending->response_length);

        err = nvs_set_blob(
            handle, IV_A_PENDING_REKEY_KEY,
            &current, sizeof(current));

        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    } else if (err == ESP_OK) {
        err = ESP_ERR_INVALID_STATE;
    }

    mbedtls_platform_zeroize(&current, sizeof(current));
    nvs_close(handle);
    return err;
}

esp_err_t iv_a_clear_pending_rekey(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }

    err = nvs_erase_key(handle, IV_A_PENDING_REKEY_KEY);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}



/* -------------------------------------------------------------------------
 * IV-E encrypted partial-rekey operational checkpoint.
 * The checkpoint is independent of the IV-A bootstrap record.
 * ------------------------------------------------------------------------- */

static int iv_e_checkpoint_sha256(
    const uint8_t *input, size_t input_length, uint8_t output[32])
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL || input == NULL || output == NULL) {
        return -1;
    }
    return mbedtls_md(md, input, input_length, output);
}

static int iv_e_checkpoint_make_aad(
    const iv_a_partial_rekey_checkpoint_t *checkpoint,
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE],
    size_t *aad_length)
{
    static const uint8_t domain[] =
        "EA-IOT-v1/IV-E/PARTIAL-REKEY-CHECKPOINT";
    uint8_t device_hash[32] = {0};
    uint8_t center_hash[32] = {0};
    size_t offset = 0U;
    int rc = -1;

    if (checkpoint == NULL || aad == NULL || aad_length == NULL) {
        return -1;
    }

    size_t device_len = strnlen(
        checkpoint->device_id,
        IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U);
    size_t center_len = strnlen(
        checkpoint->center_id,
        IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U);

    if (device_len == 0U ||
        device_len > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX ||
        center_len == 0U ||
        center_len > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX) {
        goto cleanup;
    }

    if (iv_e_checkpoint_sha256(
            (const uint8_t *)checkpoint->device_id,
            device_len, device_hash) != 0 ||
        iv_e_checkpoint_sha256(
            (const uint8_t *)checkpoint->center_id,
            center_len, center_hash) != 0) {
        goto cleanup;
    }

    const size_t domain_len = sizeof(domain) - 1U;
    const size_t required = domain_len + 32U + 32U + 8U + 8U + 32U;
    if (required > IV_A_REG_MAX_AAD_SIZE) {
        goto cleanup;
    }

    memcpy(aad + offset, domain, domain_len);
    offset += domain_len;
    memcpy(aad + offset, device_hash, sizeof(device_hash));
    offset += sizeof(device_hash);
    memcpy(aad + offset, center_hash, sizeof(center_hash));
    offset += sizeof(center_hash);

    for (int i = 7; i >= 0; --i) {
        aad[offset++] = (uint8_t)(
            checkpoint->device_counter >> (8U * (unsigned)i));
    }
    for (int i = 7; i >= 0; --i) {
        aad[offset++] = (uint8_t)(
            checkpoint->accepted_coordinator_counter >>
            (8U * (unsigned)i));
    }

    memcpy(aad + offset, checkpoint->transaction_fingerprint, 32U);
    offset += 32U;
    *aad_length = offset;
    rc = 0;

cleanup:
    mbedtls_platform_zeroize(device_hash, sizeof(device_hash));
    mbedtls_platform_zeroize(center_hash, sizeof(center_hash));
    return rc;
}

static bool iv_e_checkpoint_matches_pending(
    const iv_a_partial_rekey_checkpoint_t *checkpoint,
    const iv_a_pending_rekey_t *pending,
    const char *center_id)
{
    uint8_t request_hash[32] = {0};
    uint8_t session_hash[32] = {0};
    size_t device_len;

    if (checkpoint == NULL || pending == NULL || center_id == NULL ||
        !iv_a_pending_rekey_valid(pending) ||
        pending->phase !=
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED ||
        pending->response_length == 0U ||
        checkpoint->version !=
            IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION ||
        checkpoint->device_counter != pending->device_counter ||
        checkpoint->accepted_coordinator_counter !=
            pending->accepted_coordinator_counter ||
        !iv_a_whitening_probability_valid(
            checkpoint->whitening_probability) ||
        checkpoint->whitening_probability !=
            pending->whitening_probability ||
        strcmp(checkpoint->device_id, pending->device_id) != 0 ||
        strcmp(checkpoint->center_id, center_id) != 0) {
        return false;
    }

    device_len = strnlen(
        checkpoint->device_id,
        IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U);
    if (device_len == 0U ||
        device_len > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX) {
        return false;
    }

    if (iv_e_checkpoint_sha256(
            pending->request, pending->request_length, request_hash) != 0 ||
        memcmp(request_hash, checkpoint->transaction_fingerprint, 32U) != 0 ||
        iv_e_checkpoint_sha256(
            checkpoint->session_binding_token, 32U, session_hash) != 0 ||
        memcmp(session_hash, pending->session_binding_hash, 32U) != 0) {
        mbedtls_platform_zeroize(request_hash, sizeof(request_hash));
        mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
        return false;
    }

    mbedtls_platform_zeroize(request_hash, sizeof(request_hash));
    mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
    return true;
}

esp_err_t iv_a_save_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    const uint8_t replacement_seed[32],
    const uint8_t t_sess[32],
    const uint8_t master_key[32],
    const char *center_id)
{
    if (pending == NULL || replacement_seed == NULL || t_sess == NULL ||
        master_key == NULL || center_id == NULL ||
        !iv_a_pending_rekey_valid(pending) ||
        pending->phase !=
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED ||
        pending->accepted_coordinator_counter <=
            pending->minimum_coordinator_counter ||
        center_id[0] == '\0' ||
        strlen(center_id) > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX) {
        return ESP_ERR_INVALID_ARG;
    }

    iv_a_partial_rekey_checkpoint_t checkpoint = {0};
    iv_a_partial_rekey_checkpoint_envelope_t envelope = {0};
    uint8_t storage_key[32] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    uint8_t session_hash[32] = {0};
    size_t aad_length = 0U;
    size_t ciphertext_length = 0U;
    esp_err_t err = ESP_FAIL;

    checkpoint.version = IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION;
    checkpoint.device_counter = pending->device_counter;
    checkpoint.accepted_coordinator_counter =
        pending->accepted_coordinator_counter;
    checkpoint.whitening_probability =
        pending->whitening_probability;
    memcpy(checkpoint.replacement_seed, replacement_seed, 32U);
    memcpy(checkpoint.session_binding_token, t_sess, 32U);
    memcpy(checkpoint.device_id, pending->device_id,
           strnlen(pending->device_id,
                   IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX));
    memcpy(checkpoint.center_id, center_id, strlen(center_id));

    if (iv_e_checkpoint_sha256(
            pending->request, pending->request_length,
            checkpoint.transaction_fingerprint) != 0 ||
        iv_e_checkpoint_sha256(t_sess, 32U, session_hash) != 0 ||
        memcmp(session_hash, pending->session_binding_hash, 32U) != 0 ||
        iv_a_derive_partial_rekey_checkpoint_storage_key(
            master_key, pending->device_id, storage_key) != 0 ||
        iv_e_checkpoint_make_aad(
            &checkpoint, aad, &aad_length) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    envelope.version =
        IV_A_PARTIAL_REKEY_CHECKPOINT_ENVELOPE_VERSION;
    envelope.device_counter = checkpoint.device_counter;
    envelope.accepted_coordinator_counter =
        checkpoint.accepted_coordinator_counter;
    memcpy(envelope.device_id, checkpoint.device_id,
           sizeof(envelope.device_id));
    memcpy(envelope.center_id, checkpoint.center_id,
           sizeof(envelope.center_id));
    memcpy(envelope.transaction_fingerprint,
           checkpoint.transaction_fingerprint,
           sizeof(envelope.transaction_fingerprint));

    esp_fill_random(envelope.nonce, sizeof(envelope.nonce));

    if (iv_a_registration_encrypt(
            storage_key, envelope.nonce,
            aad, aad_length,
            (const uint8_t *)&checkpoint, sizeof(checkpoint),
            envelope.ciphertext, sizeof(envelope.ciphertext),
            &ciphertext_length) != 0 ||
        ciphertext_length > UINT16_MAX) {
        err = ESP_FAIL;
        goto cleanup;
    }
    envelope.ciphertext_length = (uint16_t)ciphertext_length;

    nvs_handle_t handle;
    err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) goto cleanup;

    /*
     * First detect an already-persisted copy of this exact transaction.
     * This makes retries safe even if activation occurred before a crash.
     */
    const char *retry_keys[] = {
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B
    };
    bool identical_checkpoint_exists = false;

    for (size_t i = 0U;
         i < sizeof(retry_keys) / sizeof(retry_keys[0]);
         ++i) {
        iv_a_partial_rekey_checkpoint_envelope_t stored = {0};
        iv_a_partial_rekey_checkpoint_t recovered = {0};
        size_t stored_size = 0U;

        esp_err_t read_err = nvs_get_blob(
            handle, retry_keys[i], NULL, &stored_size);

        if (read_err == ESP_ERR_NVS_NOT_FOUND) {
            continue;
        }
        if (read_err != ESP_OK || stored_size != sizeof(stored)) {
            continue;
        }

        size_t actual_size = sizeof(stored);
        read_err = nvs_get_blob(
            handle, retry_keys[i], &stored, &actual_size);

        if (read_err == ESP_OK && actual_size == sizeof(stored) &&
            stored.version ==
                IV_A_PARTIAL_REKEY_CHECKPOINT_ENVELOPE_VERSION &&
            stored.device_counter == checkpoint.device_counter &&
            stored.accepted_coordinator_counter ==
                checkpoint.accepted_coordinator_counter &&
            memcmp(stored.device_id, checkpoint.device_id,
                   sizeof(stored.device_id)) == 0 &&
            memcmp(stored.center_id, checkpoint.center_id,
                   sizeof(stored.center_id)) == 0 &&
            memcmp(stored.transaction_fingerprint,
                   checkpoint.transaction_fingerprint, 32U) == 0 &&
            stored.ciphertext_length ==
                sizeof(recovered) +
                IV_A_PARTIAL_REKEY_CHECKPOINT_TAG_SIZE) {
            size_t recovered_length = 0U;
            int decrypt_result = iv_a_registration_decrypt(
                storage_key, stored.nonce,
                aad, aad_length,
                stored.ciphertext, stored.ciphertext_length,
                (uint8_t *)&recovered, sizeof(recovered),
                &recovered_length);

            if (decrypt_result == 0 &&
                recovered_length == sizeof(recovered) &&
                iv_e_checkpoint_matches_pending(
                    &recovered, pending, center_id) &&
                memcmp(recovered.replacement_seed,
                       replacement_seed, 32U) == 0 &&
                memcmp(recovered.session_binding_token,
                       t_sess, 32U) == 0) {
                identical_checkpoint_exists = true;
            }
        }

        mbedtls_platform_zeroize(&stored, sizeof(stored));
        mbedtls_platform_zeroize(&recovered, sizeof(recovered));

        if (identical_checkpoint_exists) {
            break;
        }
    }

    if (identical_checkpoint_exists) {
        nvs_close(handle);
        err = ESP_OK;
        goto cleanup;
    }

    /*
     * Stage into the inactive slot. The active slot is never overwritten.
     */
    uint8_t active_slot = 0U;
    uint8_t target_slot = 0U;
    size_t existing_size = 0U;

    err = nvs_get_u8(
        handle, IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE, &active_slot);

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        /* Migrate legacy single-slot state without overwriting it. */
        err = nvs_get_blob(
            handle, IV_E_PARTIAL_REKEY_CHECKPOINT_KEY,
            NULL, &existing_size);

        if (err == ESP_OK) {
            active_slot = IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A;
            target_slot = IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B;
        } else if (err == ESP_ERR_NVS_NOT_FOUND) {
            active_slot = 0U;
            target_slot = IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A;
            err = ESP_OK;
        }
    } else if (err == ESP_OK) {
        if (active_slot == IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A) {
            target_slot = IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B;
        } else if (active_slot ==
                   IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B) {
            target_slot = IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A;
        } else {
            err = ESP_ERR_INVALID_STATE;
        }
    }

    if (err == ESP_OK) {
        const char *target_key =
            target_slot == IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A
                ? IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A
                : IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B;

        err = nvs_set_blob(
            handle, target_key, &envelope, sizeof(envelope));
        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    }

    nvs_close(handle);

cleanup:
    mbedtls_platform_zeroize(&checkpoint, sizeof(checkpoint));
    mbedtls_platform_zeroize(&envelope, sizeof(envelope));
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
    return err;
}

esp_err_t iv_a_load_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    iv_a_partial_rekey_checkpoint_t *checkpoint,
    const uint8_t master_key[32],
    const char *center_id,
    uint8_t *matched_slot)
{
    if (pending == NULL || checkpoint == NULL || master_key == NULL ||
        center_id == NULL || matched_slot == NULL ||
        !iv_a_pending_rekey_valid(pending) ||
        pending->phase !=
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        return ESP_ERR_INVALID_ARG;
    }

    memset(checkpoint, 0, sizeof(*checkpoint));

    if (center_id[0] == '\0' ||
        strlen(center_id) > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX) {
        return ESP_ERR_INVALID_ARG;
    }

    iv_a_partial_rekey_checkpoint_envelope_t envelope = {0};
    uint8_t storage_key[32] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0U;
    size_t plaintext_length = 0U;
    bool found = false;
    esp_err_t err = ESP_ERR_NVS_NOT_FOUND;

    /*
     * Search staged slots before the legacy key. A candidate is accepted
     * only after authenticated decryption and exact pending-transaction
     * matching. Slot selection is deliberately not changed by this loader.
     */
    const char *candidate_keys[] = {
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B,
        IV_E_PARTIAL_REKEY_CHECKPOINT_KEY
    };

    checkpoint->version = IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION;
    checkpoint->device_counter = pending->device_counter;
    checkpoint->accepted_coordinator_counter =
        pending->accepted_coordinator_counter;

    memcpy(checkpoint->device_id, pending->device_id,
           strnlen(pending->device_id,
                   IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX));
    memcpy(checkpoint->center_id, center_id, strlen(center_id));

    if (iv_e_checkpoint_sha256(
            pending->request, pending->request_length,
            checkpoint->transaction_fingerprint) != 0 ||
        iv_e_checkpoint_make_aad(
            checkpoint, aad, &aad_length) != 0 ||
        iv_a_derive_partial_rekey_checkpoint_storage_key(
            master_key, pending->device_id, storage_key) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    nvs_handle_t handle;
    err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) goto cleanup;

    err = ESP_ERR_NVS_NOT_FOUND;

    for (size_t i = 0U;
         i < sizeof(candidate_keys) / sizeof(candidate_keys[0]);
         ++i) {
        memset(&envelope, 0, sizeof(envelope));

        size_t stored_size = 0U;
        esp_err_t read_err = nvs_get_blob(
            handle, candidate_keys[i], NULL, &stored_size);

        if (read_err == ESP_ERR_NVS_NOT_FOUND) {
            continue;
        }
        if (read_err != ESP_OK) {
            err = read_err;
            break;
        }
        if (stored_size != sizeof(envelope)) {
            err = ESP_ERR_INVALID_SIZE;
            continue;
        }

        size_t actual = sizeof(envelope);
        read_err = nvs_get_blob(
            handle, candidate_keys[i], &envelope, &actual);

        if (read_err != ESP_OK || actual != sizeof(envelope)) {
            err = read_err == ESP_OK ? ESP_ERR_INVALID_SIZE : read_err;
            continue;
        }

        if (envelope.version !=
                IV_A_PARTIAL_REKEY_CHECKPOINT_ENVELOPE_VERSION ||
            envelope.device_counter != pending->device_counter ||
            envelope.accepted_coordinator_counter !=
                pending->accepted_coordinator_counter ||
            memcmp(envelope.device_id, pending->device_id,
                   sizeof(envelope.device_id)) != 0 ||
            memcmp(envelope.center_id, center_id,
                   strlen(center_id)) != 0 ||
            envelope.center_id[strlen(center_id)] != '\0' ||
            iv_e_checkpoint_sha256(
                pending->request, pending->request_length,
                checkpoint->transaction_fingerprint) != 0 ||
            memcmp(envelope.transaction_fingerprint,
                   checkpoint->transaction_fingerprint, 32U) != 0 ||
            envelope.ciphertext_length !=
                sizeof(*checkpoint) +
                IV_A_PARTIAL_REKEY_CHECKPOINT_TAG_SIZE) {
            err = ESP_ERR_INVALID_SIZE;
            continue;
        }

        memset(checkpoint->replacement_seed, 0,
               sizeof(checkpoint->replacement_seed));
        memset(checkpoint->session_binding_token, 0,
               sizeof(checkpoint->session_binding_token));

        plaintext_length = 0U;
        int decrypt_result = iv_a_registration_decrypt(
            storage_key, envelope.nonce,
            aad, aad_length,
            envelope.ciphertext, envelope.ciphertext_length,
            (uint8_t *)checkpoint, sizeof(*checkpoint),
            &plaintext_length);

        if (decrypt_result == 0 &&
            plaintext_length == sizeof(*checkpoint) &&
            iv_e_checkpoint_matches_pending(
                checkpoint, pending, center_id)) {
            found = true;
            *matched_slot = (uint8_t)(i + 1U);
            err = ESP_OK;
            break;
        }

        err = ESP_ERR_INVALID_STATE;
    }

    nvs_close(handle);

    if (!found && err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_ERR_NVS_NOT_FOUND;
    }

cleanup:
    mbedtls_platform_zeroize(&envelope, sizeof(envelope));
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));

    if (err != ESP_OK) {
        mbedtls_platform_zeroize(checkpoint, sizeof(*checkpoint));
    }

    return err;
}


esp_err_t iv_a_load_active_partial_rekey_checkpoint(
    iv_a_partial_rekey_checkpoint_t *checkpoint,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id,
    uint8_t *matched_slot)
{
    if (checkpoint == NULL || master_key == NULL ||
        device_id == NULL || center_id == NULL ||
        matched_slot == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    memset(checkpoint, 0, sizeof(*checkpoint));
    *matched_slot = 0U;

    size_t device_len = strnlen(
        device_id, IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U);
    size_t center_len = strnlen(
        center_id, IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U);

    if (device_len == 0U ||
        device_len > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX ||
        center_len == 0U ||
        center_len > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX) {
        return ESP_ERR_INVALID_ARG;
    }

    iv_a_partial_rekey_checkpoint_envelope_t envelope = {0};
    iv_a_partial_rekey_checkpoint_t aad_checkpoint = {0};
    uint8_t storage_key[32] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0U;
    size_t plaintext_length = 0U;
    uint64_t persistent_device_counter = 0U;
    uint64_t persistent_coordinator_counter = 0U;
    esp_err_t err = ESP_FAIL;
    nvs_handle_t handle;
    bool handle_open = false;

    err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) {
        goto cleanup;
    }
    handle_open = true;

    uint8_t active_slot = 0U;
    err = nvs_get_u8(
        handle, IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE, &active_slot);
    if (err != ESP_OK) {
        goto cleanup;
    }

    const char *active_key = NULL;
    if (active_slot == IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A) {
        active_key = IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A;
    } else if (active_slot == IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B) {
        active_key = IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B;
    } else {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    size_t stored_size = 0U;
    err = nvs_get_blob(handle, active_key, NULL, &stored_size);
    if (err != ESP_OK) {
        goto cleanup;
    }
    if (stored_size != sizeof(envelope)) {
        err = ESP_ERR_INVALID_SIZE;
        goto cleanup;
    }

    size_t actual_size = sizeof(envelope);
    err = nvs_get_blob(
        handle, active_key, &envelope, &actual_size);
    if (err != ESP_OK) {
        goto cleanup;
    }
    if (actual_size != sizeof(envelope)) {
        err = ESP_ERR_INVALID_SIZE;
        goto cleanup;
    }

    nvs_close(handle);
    handle_open = false;

    if (envelope.version !=
            IV_A_PARTIAL_REKEY_CHECKPOINT_ENVELOPE_VERSION ||
        envelope.ciphertext_length !=
            sizeof(*checkpoint) +
            IV_A_PARTIAL_REKEY_CHECKPOINT_TAG_SIZE ||
        strnlen(envelope.device_id, sizeof(envelope.device_id)) !=
            device_len ||
        strnlen(envelope.center_id, sizeof(envelope.center_id)) !=
            center_len ||
        memcmp(envelope.device_id, device_id, device_len) != 0 ||
        memcmp(envelope.center_id, center_id, center_len) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    aad_checkpoint.version = IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION;
    aad_checkpoint.device_counter = envelope.device_counter;
    aad_checkpoint.accepted_coordinator_counter =
        envelope.accepted_coordinator_counter;
    memcpy(aad_checkpoint.device_id, envelope.device_id,
           sizeof(aad_checkpoint.device_id));
    memcpy(aad_checkpoint.center_id, envelope.center_id,
           sizeof(aad_checkpoint.center_id));
    memcpy(aad_checkpoint.transaction_fingerprint,
           envelope.transaction_fingerprint,
           sizeof(aad_checkpoint.transaction_fingerprint));

    if (iv_a_derive_partial_rekey_checkpoint_storage_key(
            master_key, device_id, storage_key) != 0 ||
        iv_e_checkpoint_make_aad(
            &aad_checkpoint, aad, &aad_length) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    int decrypt_result = iv_a_registration_decrypt(
        storage_key, envelope.nonce,
        aad, aad_length,
        envelope.ciphertext, envelope.ciphertext_length,
        (uint8_t *)checkpoint, sizeof(*checkpoint),
        &plaintext_length);

    if (decrypt_result != 0 ||
        plaintext_length != sizeof(*checkpoint)) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    if (checkpoint->version !=
            IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION ||
        !iv_a_whitening_probability_valid(
            checkpoint->whitening_probability) ||
        checkpoint->device_counter != envelope.device_counter ||
        checkpoint->accepted_coordinator_counter !=
            envelope.accepted_coordinator_counter ||
        strcmp(checkpoint->device_id, device_id) != 0 ||
        strcmp(checkpoint->center_id, center_id) != 0 ||
        memcmp(checkpoint->transaction_fingerprint,
               envelope.transaction_fingerprint, 32U) != 0) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    if (iv_a_rekey_load_persistent_counters(
            &persistent_device_counter,
            &persistent_coordinator_counter) != 0 ||
        checkpoint->device_counter > persistent_device_counter ||
        checkpoint->accepted_coordinator_counter !=
            persistent_coordinator_counter) {
        err = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }

    *matched_slot = active_slot;
    err = ESP_OK;

cleanup:
    if (handle_open) {
        nvs_close(handle);
    }
    mbedtls_platform_zeroize(&envelope, sizeof(envelope));
    mbedtls_platform_zeroize(&aad_checkpoint, sizeof(aad_checkpoint));
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));

    if (err != ESP_OK) {
        mbedtls_platform_zeroize(checkpoint, sizeof(*checkpoint));
        *matched_slot = 0U;
    }

    return err;
}

esp_err_t iv_a_activate_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    const uint8_t master_key[32],
    const char *center_id)
{
    if (pending == NULL || master_key == NULL || center_id == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    iv_a_partial_rekey_checkpoint_t checkpoint = {0};
    uint8_t matched_slot = 0U;

    esp_err_t err = iv_a_load_partial_rekey_checkpoint(
        pending, &checkpoint, master_key, center_id, &matched_slot);

    mbedtls_platform_zeroize(&checkpoint, sizeof(checkpoint));

    if (err != ESP_OK) {
        return err;
    }

    if (matched_slot != IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A &&
        matched_slot != IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B) {
        return ESP_ERR_INVALID_STATE;
    }

    nvs_handle_t handle;
    err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }

    uint8_t current_slot = 0U;
    err = nvs_get_u8(
        handle, IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE, &current_slot);

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        /* First activation, or migration from a legacy checkpoint. */
        err = ESP_OK;
    } else if (err == ESP_OK &&
               current_slot !=
                   IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_A &&
               current_slot !=
                   IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE_B) {
        err = ESP_ERR_INVALID_STATE;
    }

    if (err == ESP_OK && current_slot != matched_slot) {
        err = nvs_set_u8(
            handle, IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE, matched_slot);
        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
    }

    nvs_close(handle);
    return err;
}

esp_err_t iv_a_clear_partial_rekey_checkpoint(void)
{
    static const char *keys[] = {
        IV_E_PARTIAL_REKEY_CHECKPOINT_KEY,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_A,
        IV_E_PARTIAL_REKEY_CHECKPOINT_SLOT_B,
        IV_E_PARTIAL_REKEY_CHECKPOINT_ACTIVE
    };

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }

    for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        err = nvs_erase_key(handle, keys[i]);

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }

        if (err != ESP_OK) {
            break;
        }
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}
