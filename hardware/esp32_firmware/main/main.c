#include <stdio.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include <sys/param.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_random.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "experiment_nvs_namespace.h"
#include "driver/gpio.h"
#include "mbedtls/md.h"
#include "cJSON.h"
#include "sdkconfig.h"
#include "initialization.h"
#include "runtime_config.h"
#include "iv_a_registration.h"
#include "iv_a_kdf.h"
#include "iv_a_x25519.h"
#include "iv_a_session_transcript.h"
#include "operational_state.h"
#include "key_manager.h"
#include "operation_cycles.h"
#include "data_plane.h"
#include "secure_transport.h"
#include "ack_manager.h"
#include "retransmission.h"
#include "recovery.h"
#include "sync_protocol.h"
#include "freshness_protocol.h"
#include "recovery_observation.h"
#include "recovery_candidate.h"
#include "energy_monitor.h"
#include "energy_batch.h"
#include "energy_batch_telemetry.h"
#include "energy_batch_config.h"
#include "mbedtls/aes.h"
#include "auxiliary_generator.h"
#include "state_generator.h"
#include "state_derivation.h"
#include "rekey_transaction.h"
#include "rekey_state_adapter.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "mbedtls/platform_util.h"

static const char *TAG = "ESP32-IOT";
static EventGroupHandle_t wifi_events;
#define WIFI_CONNECTED_BIT BIT0
#define RX_BUFFER 2048
#define IV_A_IVRP_ENVELOPE_HEADER_SIZE 25U
#define IV_A_IVRP_ENVELOPE_TAG_SIZE 32U
#define IV_A_IVRP_ENVELOPE_MAX_SIZE (IV_A_IVRP_ENVELOPE_HEADER_SIZE + IV_A_PACKET_HEADER_SIZE + IV_A_PACKET_MAX_PAYLOAD + IV_A_AEAD_TAG_SIZE + IV_A_IVRP_ENVELOPE_TAG_SIZE)

static uint8_t device_key[32];
static const uint8_t *active_mac_key = NULL;
static uint64_t boot_counter = 0;
static uint64_t tx_seq = 0;
static uint64_t tx_seq_limit = 0;
static int sock_fd = -1;

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
static int experimental_udp_fd = -1;
#endif

/*
 * UDP transport preserves the existing authenticated
 * application messages and four-byte binary framing.
 *
 * One complete protocol message occupies one datagram.
 */
#define IV_G_UDP_PREFIX_SIZE 4U
#define IV_G_UDP_ACK_TIMEOUT_US 40000LL

#define IV_G_UDP_BINARY_MAX_SIZE \
    (IV_G_UDP_PREFIX_SIZE + IV_A_IVRP_ENVELOPE_MAX_SIZE)

#define IV_G_UDP_DATAGRAM_MAX_SIZE \
    ((RX_BUFFER > IV_G_UDP_BINARY_MAX_SIZE) ? \
        RX_BUFFER : IV_G_UDP_BINARY_MAX_SIZE)

/* IV-A outputs retained for the subsequent methodology stages. */
static uint8_t iv_a_bootstrap_seed[32];
static uint8_t iv_a_session_binding_token[32];
static uint8_t iv_a_transcript_hash_value[32];
static iv_a_session_keys_t iv_a_session_keys;
static bool iv_a_session_keys_ready = false;
static bool iv_a_bootstrap_ready = false;
static iv_a_operational_state_t iv_a_operational_state;
static bool iv_a_operational_state_ready = false;


/* Runtime values received from the desktop controller. */
static char operating_mode[12] = "UNKNOWN";
static float whitening_probability = 0.0f;
static int key_update_interval_s = 10;
static int tx_limit_pps = 1;
/*
 * Most recently applied authenticated runtime profile.
 * This value is not an independent recovery authorization.
 */
static int recovery_depth = 3;

/*
 * Device-supported reconstruction capability.
 *
 * The controller independently restricts the actual
 * replay depth using its authenticated runtime policy
 * and persistent recovery budgets.
 */
#define IV_G_RECOVERY_CAPABILITY IV_A_SYNC_MAX_DEPTH

static iv_a_recovery_state_t iv_a_recovery_state;
static bool iv_a_recovery_state_ready = false;

/* Physical energy-monitor and measured telemetry state. */
static iv_a_energy_monitor_t energy_monitor;
static bool energy_monitor_ready = false;
/*
 * Controlled experimental initial residual energy.
 * Computational batch modes retain the full reference budget.
 * Physical cumulative energy remains independent.
 */
#ifdef CONFIG_IV_G_EXPERIMENTAL_INITIAL_ENERGY_PERCENT
#define IV_G_INITIAL_ENERGY_PERCENT CONFIG_IV_G_EXPERIMENTAL_INITIAL_ENERGY_PERCENT
#else
#define IV_G_INITIAL_ENERGY_PERCENT 100
#endif

#define IV_G_INITIAL_NORMALIZED_ENERGY ((float)IV_G_INITIAL_ENERGY_PERCENT / 100.0f)

/*
 * Explicit experimental controller energy source.
 *
 * Controlled residual energy is an experimental input,
 * not a physical energy measurement.
 *
 * Physical energy accounting remains the default.
 * Controlled execution requires separate startup and
 * experiment-source configuration.
 */
#ifndef IV_G_CONTROLLED_ENERGY_ENABLED
#ifdef CONFIG_IV_G_CONTROLLED_ENERGY_INPUT
#define IV_G_CONTROLLED_ENERGY_ENABLED 1
#else
#define IV_G_CONTROLLED_ENERGY_ENABLED 0
#endif
#endif

#if IV_G_CONTROLLED_ENERGY_ENABLED != 0 && \
    IV_G_CONTROLLED_ENERGY_ENABLED != 1
#error "Invalid controlled energy source selection"
#endif

#if IV_G_CONTROLLED_ENERGY_ENABLED

#if !defined(CONFIG_IV_G_MODE_OPERATIONAL)
#error "Controlled energy requires operational mode"
#endif

#if !defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
#error "Controlled energy requires experimental transport"
#endif

#if IV_G_INITIAL_ENERGY_PERCENT != 90 && \
    IV_G_INITIAL_ENERGY_PERCENT != 50 && \
    IV_G_INITIAL_ENERGY_PERCENT != 20
#error "Unsupported controlled residual-energy condition"
#endif

#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)

#if IV_G_INITIAL_ENERGY_PERCENT != 90
#error "Dynamic controlled energy requires initial energy of 90 percent"
#endif

#if CONFIG_IV_G_EXPERIMENTAL_DURATION_S != 900
#error "Dynamic controlled energy requires a 900-second experiment"
#endif

#endif

#endif


static float normalized_energy =
    IV_G_INITIAL_NORMALIZED_ENERGY;
static float offered_traffic_pps = 0.0f;
/*
 * Runtime synchronization state for manuscript Section IV-G.
 *
 * Owned by the device protocol task.
 * A fresh boot does not establish authenticated synchronization.
 */
typedef enum {
    IV_G_SYNC_UNSYNC = 0,
    IV_G_SYNC_DEGRADED,
    IV_G_SYNC_SYNCED
} iv_g_sync_state_t;

static iv_g_sync_state_t runtime_sync_state =
    IV_G_SYNC_UNSYNC;

static const char *runtime_sync_state_name(
    iv_g_sync_state_t state)
{
    switch (state) {
        case IV_G_SYNC_SYNCED:
            return "SYNCED";

        case IV_G_SYNC_DEGRADED:
            return "DEGRADED";

        case IV_G_SYNC_UNSYNC:
        default:
            return "UNSYNC";
    }
}

static uint64_t energy_consumed_uj = 0ULL;

/*
 * Boot-local counter of successfully accounted energy samples.
 * Owned exclusively by the energy-monitoring task after startup.
 */
static uint64_t energy_successful_sample_count = 0ULL;
static int64_t energy_last_sample_us = 0;
static int64_t energy_last_persist_us = 0;
static const double ENERGY_REFERENCE_BUDGET_J = 26640.0;
static const int64_t ENERGY_PERSIST_INTERVAL_US = 60000000LL;

/*
 * Independent physical energy sampling.
 *
 * Nominal period: 10 ms (100 samples/s).
 * Integration uses measured elapsed time, not the nominal period.
 */
#define ENERGY_SAMPLE_PERIOD_MS 10U
#define ENERGY_MAX_ACQUISITION_US ((int64_t)ENERGY_SAMPLE_PERIOD_MS * 1000LL)
#define ENERGY_MAX_SAMPLE_GAP_US 100000LL

/*
 * Diagnostic telemetry interval only.
 * Physical sampling and integration remain independent.
 */
#define IV_G_ENERGY_TELEMETRY_INTERVAL_US 1000000LL

static int64_t iv_g_last_energy_telemetry_us = 0;
#define ENERGY_SNAPSHOT_MAX_AGE_US 100000LL

/*
 * After startup, the energy task exclusively owns the monitor,
 * cumulative energy accumulator and persistence timestamps.
 *
 * The protocol task reads only the published snapshot.
 */
static double energy_previous_power_w = 0.0;
static bool energy_accounting_fault = false;

/*
 * Persistent experiment accounting-history marker.
 *
 * CLEAN: explicitly reset experiment accumulator.
 * OPEN: accounting has started; a subsequent reboot
 *       cannot establish uninterrupted measurement history.
 */
#define ENERGY_HISTORY_NVS_KEY "energy_history"
#define ENERGY_RUN_NVS_KEY "energy_run_id"

static uint64_t energy_run_id = 0ULL;
#define ENERGY_HISTORY_CLEAN 0U
#define ENERGY_HISTORY_OPEN  1U

static portMUX_TYPE energy_snapshot_lock =
    portMUX_INITIALIZER_UNLOCKED;

typedef struct {
    float remaining;
    int64_t sampled_at_us;
    uint64_t cumulative_energy_uj;
    uint64_t successful_sample_count;
    bool valid;
} iv_a_energy_snapshot_t;

static iv_a_energy_snapshot_t energy_snapshot = {
    .remaining = 0.0f,
    .sampled_at_us = 0,
    .cumulative_energy_uj = 0ULL,
    .successful_sample_count = 0ULL,
    .valid = false,
};
/*
 * Independent deterministic application traffic source.
 *
 * Logical arrivals are defined by the monotonic clock and
 * configured offered load, not by successful transmissions.
 *
 * No unlimited application backlog is maintained.
 * Arrivals not admitted for transmission are discarded.
 */

#define APP_TRAFFIC_SECOND_US 1000000LL

#if !defined(CONFIG_APP_OFFERED_LOAD_PPS)
#error "Application offered-load configuration is required"
#endif

#if CONFIG_APP_OFFERED_LOAD_PPS != 1 && \
    CONFIG_APP_OFFERED_LOAD_PPS != 2 && \
    CONFIG_APP_OFFERED_LOAD_PPS != 5
#error "Unsupported hardware application offered load"
#endif

static int64_t application_source_start_us = 0;

static uint64_t application_generated_total = 0ULL;
static uint64_t application_admitted_total = 0ULL;
static uint64_t application_discarded_total = 0ULL;

/*
 * IV-G: independent application transport accounting.
 *
 * These counters are diagnostic quantities and must not
 * influence the offered-load observation or controller
 * transmission-rate selection.
 */
static uint64_t application_tx_attempt_total = 0ULL;
static uint64_t application_tx_completed_total = 0ULL;

static uint64_t application_retry_attempt_total = 0ULL;
static uint64_t application_retry_completed_total = 0ULL;

static uint64_t application_ack_success_total = 0ULL;
static uint64_t application_ack_rejected_total = 0ULL;

/*
 * Diagnostic publication interval only.
 * Does not control application admission or transmission.
 */
#define IV_G_TRAFFIC_TELEMETRY_INTERVAL_US 1000000LL

static int64_t iv_g_last_traffic_telemetry_us = 0;

static int64_t application_last_tx_us = 0;

static uint64_t application_observed_arrival = 0ULL;

/* End of the most recent completed offered-load window. */
static int64_t offered_traffic_sampled_at_us = 0;

static bool application_source_ready = false;


static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    if (hex == NULL || out == NULL || out_len == 0 ||
        out_len > SIZE_MAX / 2) {
        return -1;
    }

    if (strlen(hex) != out_len * 2) {
        return -1;
    }

    for (size_t i = 0; i < out_len; i++) {
        unsigned char high = (unsigned char)hex[2 * i];
        unsigned char low = (unsigned char)hex[2 * i + 1];
        int hi, lo;

        if (high >= '0' && high <= '9') hi = high - '0';
        else if (high >= 'a' && high <= 'f') hi = high - 'a' + 10;
        else if (high >= 'A' && high <= 'F') hi = high - 'A' + 10;
        else return -1;

        if (low >= '0' && low <= '9') lo = low - '0';
        else if (low >= 'a' && low <= 'f') lo = low - 'a' + 10;
        else if (low >= 'A' && low <= 'F') lo = low - 'A' + 10;
        else return -1;

        out[i] = (uint8_t)((hi << 4) | lo);
    }

    return 0;
}


/*
 * Return success only when the complete datagram
 * has been accepted by the local socket.
 *
 * Socket acceptance does not establish peer delivery.
 */
static int iv_g_udp_send_datagram(
    int fd,
    const uint8_t *data,
    size_t length,
    int flags)
{
    if (fd < 0 ||
        data == NULL ||
        length == 0U ||
        length > IV_G_UDP_DATAGRAM_MAX_SIZE) {
        return -1;
    }

    int sent;

    do {
        sent = send(fd, data, length, flags);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -1;
    }

    return (size_t)sent == length ? 0 : -1;
}


/*
 * Return values:
 *   0: complete datagram received
 *   1: receive timeout or temporary unavailability
 *  -1: invalid datagram or transport failure
 *
 * The additional receive byte detects datagrams
 * exceeding the permitted destination capacity.
 */
static int iv_g_udp_receive_datagram(
    int fd,
    uint8_t *output,
    size_t capacity,
    size_t *received_length,
    int flags)
{
    uint8_t wire[IV_G_UDP_DATAGRAM_MAX_SIZE + 1U];

    if (received_length != NULL) {
        *received_length = 0U;
    }

    if (fd < 0 ||
        output == NULL ||
        received_length == NULL ||
        capacity == 0U ||
        capacity > IV_G_UDP_DATAGRAM_MAX_SIZE) {
        return -1;
    }

    int received;

    do {
        received = recv(
            fd,
            wire,
            capacity + 1U,
            flags
        );
    } while (received < 0 && errno == EINTR);

    if (received < 0) {

        if (errno == EAGAIN ||
            errno == EWOULDBLOCK) {
            return 1;
        }

        return -1;
    }

    if (received == 0 ||
        (size_t)received > capacity) {
        return -1;
    }

    memcpy(output, wire, (size_t)received);

    *received_length = (size_t)received;

    return 0;
}


/*
 * Preserve the existing four-byte big-endian
 * binary frame format inside one UDP datagram.
 */
static int iv_g_udp_encode_binary_frame(
    const uint8_t *frame,
    size_t frame_length,
    uint8_t *wire,
    size_t wire_capacity,
    size_t *wire_length)
{
    if (wire_length != NULL) {
        *wire_length = 0U;
    }

    if (frame == NULL ||
        wire == NULL ||
        wire_length == NULL ||
        frame_length == 0U ||
        frame_length > IV_A_IVRP_ENVELOPE_MAX_SIZE ||
        wire_capacity < IV_G_UDP_PREFIX_SIZE ||
        frame_length >
            wire_capacity - IV_G_UDP_PREFIX_SIZE) {
        return -1;
    }

    wire[0] = (uint8_t)(frame_length >> 24);
    wire[1] = (uint8_t)(frame_length >> 16);
    wire[2] = (uint8_t)(frame_length >> 8);
    wire[3] = (uint8_t)frame_length;

    memcpy(
        wire + IV_G_UDP_PREFIX_SIZE,
        frame,
        frame_length
    );

    *wire_length =
        IV_G_UDP_PREFIX_SIZE + frame_length;

    return 0;
}


static int iv_g_udp_decode_binary_frame(
    const uint8_t *wire,
    size_t wire_length,
    uint8_t *frame,
    size_t capacity,
    size_t *frame_length)
{
    if (frame_length != NULL) {
        *frame_length = 0U;
    }

    if (wire == NULL ||
        frame == NULL ||
        frame_length == NULL ||
        wire_length <= IV_G_UDP_PREFIX_SIZE ||
        wire_length > IV_G_UDP_BINARY_MAX_SIZE) {
        return -1;
    }

    const uint32_t length =
        ((uint32_t)wire[0] << 24) |
        ((uint32_t)wire[1] << 16) |
        ((uint32_t)wire[2] << 8) |
        (uint32_t)wire[3];

    if (length == 0U ||
        length > capacity ||
        length > IV_A_IVRP_ENVELOPE_MAX_SIZE ||
        (size_t)length !=
            wire_length - IV_G_UDP_PREFIX_SIZE) {
        return -1;
    }

    memcpy(
        frame,
        wire + IV_G_UDP_PREFIX_SIZE,
        (size_t)length
    );

    *frame_length = (size_t)length;

    return 0;
}


static int send_all(const char *data, size_t length)
{
    size_t offset = 0;

    while (offset < length) {
        int sent = send(sock_fd, data + offset, length - offset, 0);
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent <= 0) {
            const int socket_error = sent < 0 ? errno : 0;
            ESP_LOGE(TAG,
                     "TCP transmission failed: result=%d, errno=%d, offset=%zu, length=%zu",
                     sent, socket_error, offset, length);
            return -1;
        }
        offset += (size_t)sent;
    }

    return 0;
}

static int send_json_line(cJSON *root)
{
    if (root == NULL || sock_fd < 0) return -1;

    char *serialized = cJSON_PrintUnformatted(root);
    if (serialized == NULL) return -1;

    size_t length = strlen(serialized);
    if (length == 0 || length >= RX_BUFFER) {
        ESP_LOGE(TAG, "Outgoing JSON message exceeds the buffer limit");
        free(serialized);
        return -1;
    }

    int rc = send_all(serialized, length);

    free(serialized);

    if (rc != 0) return -1;

    const char newline = '\n';
    return send_all(&newline, 1);
}

static void bytes_to_hex(const uint8_t *input, size_t length,
                         char *output)
{
    static const char hex[] = "0123456789abcdef";

    for (size_t i = 0; i < length; i++) {
        output[2 * i] = hex[input[i] >> 4];
        output[2 * i + 1] = hex[input[i] & 0x0f];
    }

    output[2 * length] = '\0';
}

static int make_hmac(const uint8_t key[32], const char *type,
                     const char *device_id, uint64_t seq,
                     const char *body, char out_hex[65])
{
    if (key == NULL || type == NULL || device_id == NULL ||
        body == NULL || out_hex == NULL) return -1;

    char input[1024];
    int n = snprintf(input, sizeof(input), "%s|%s|%" PRIu64 "|%s",
                     type, device_id, seq, body);
    if (n < 0 || n >= (int)sizeof(input)) return -1;

    unsigned char digest[32];
    const mbedtls_md_info_t *info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) return -1;

    int rc = mbedtls_md_hmac(info, key, 32,
                             (const unsigned char *)input, (size_t)n, digest);
    if (rc == 0) {
        for (int i = 0; i < 32; i++)
            snprintf(out_hex + (2 * i), 3, "%02x", digest[i]);
        out_hex[64] = '\0';
    }

    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(input, sizeof(input));
    return rc;
}

static bool constant_time_equal(const char *a, const char *b)
{
    if (!a || !b || strlen(a) != strlen(b)) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < strlen(a); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int reserve_next_tx_sequence(uint64_t *sequence)
{
    if (sequence == NULL) return -1;

    if (tx_seq >= tx_seq_limit) {
        esp_err_t err = iv_a_reserve_tx_sequence_block(
            &tx_seq, &tx_seq_limit
        );

        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Cannot reserve TX sequence block: %s",
                     esp_err_to_name(err));
            return -1;
        }
    }

    *sequence = tx_seq++;
    return 0;
}

static int send_signed(const char *type, const char *body, uint64_t *sequence_out)
{
    char mac[65] = {0};
    cJSON *root = NULL;
    uint64_t sequence = 0;
    int result = -1;

    if (active_mac_key == NULL || type == NULL || body == NULL) {
        ESP_LOGE(TAG, "Cannot sign without an authenticated session");
        goto cleanup;
    }

    if (reserve_next_tx_sequence(&sequence) != 0) {
        goto cleanup;
    }

    if (make_hmac(active_mac_key, type, CONFIG_DEVICE_ID,
                  sequence, body, mac) != 0) {
        goto cleanup;
    }

    root = cJSON_CreateObject();
    if (root == NULL) {
        goto cleanup;
    }

    bool json_ok =
        cJSON_AddStringToObject(root, "type", type) != NULL &&
        cJSON_AddStringToObject(root, "device_id", CONFIG_DEVICE_ID) != NULL &&
        cJSON_AddNumberToObject(root, "seq", (double)sequence) != NULL &&
        cJSON_AddStringToObject(root, "body", body) != NULL &&
        cJSON_AddStringToObject(root, "mac", mac) != NULL;

    if (!json_ok) {
        ESP_LOGE(TAG, "Could not construct complete authenticated JSON message");
        goto cleanup;
    }

    if (send_json_line(root) != 0) {
        goto cleanup;
    }

    if (sequence_out != NULL) {
        *sequence_out = sequence;
    }

    ESP_LOGD(TAG, "Transmitted sequence: %llu",
             (unsigned long long)sequence);
    result = 0;

cleanup:
    if (root != NULL) {
        cJSON_Delete(root);
    }
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return result;
}

static int verify_server_message(const char *line, char *type_out,
                                 char *body_out, size_t body_size,
                                 uint64_t *seq_out)
{
    if (active_mac_key == NULL || line == NULL ||
        type_out == NULL || body_out == NULL ||
        body_size == 0 || seq_out == NULL) return -1;

    cJSON *root = cJSON_Parse(line);
    if (root == NULL) return -1;

    cJSON *type = cJSON_GetObjectItem(root, "type");
    cJSON *id = cJSON_GetObjectItem(root, "device_id");
    cJSON *seq = cJSON_GetObjectItem(root, "seq");
    cJSON *body = cJSON_GetObjectItem(root, "body");
    cJSON *mac = cJSON_GetObjectItem(root, "mac");

    int rc = -1;
    if (cJSON_IsString(type) && cJSON_IsString(id) &&
        cJSON_IsNumber(seq) && cJSON_IsString(body) &&
        cJSON_IsString(mac) &&
        strcmp(id->valuestring, CONFIG_DEVICE_ID) == 0 &&
        strlen(type->valuestring) < 24 &&
        strlen(body->valuestring) < body_size) {

        double value = seq->valuedouble;
        const double max_safe = 9007199254740991.0;

        if (value >= 0.0 && value <= max_safe &&
            value == (double)(uint64_t)value) {
            uint64_t server_seq = (uint64_t)value;
            char expected[65];

            if (make_hmac(active_mac_key, type->valuestring,
                          id->valuestring, server_seq,
                          body->valuestring, expected) == 0 &&
                constant_time_equal(expected, mac->valuestring)) {
                strlcpy(type_out, type->valuestring, 24);
                strlcpy(body_out, body->valuestring, body_size);
                *seq_out = server_seq;
                rc = 0;
            }
            mbedtls_platform_zeroize(expected, sizeof(expected));
        }
    }

    cJSON_Delete(root);
    return rc;
}

static int receive_line(char *buffer, size_t size);

/*
 * Energy accounting uses a separate NVS key in the existing "iv_a"
 * namespace. The value is cumulative consumed energy in microjoules.
 */
static int persist_energy_accounting(void)
{
    if (energy_accounting_fault) {
        ESP_LOGE(
            TAG,
            "Refusing persistence of invalid energy history"
        );
        return -1;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(IV_A_ACTIVE_NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Energy NVS open failed: %s", esp_err_to_name(err));
        return -1;
    }

    err = nvs_set_u64(handle, "energy_uj", energy_consumed_uj);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Energy NVS commit failed: %s", esp_err_to_name(err));
        return -1;
    }

    energy_last_persist_us = esp_timer_get_time();
    ESP_LOGI(TAG, "Persisted cumulative energy: %.6f J",
             (double)energy_consumed_uj / 1000000.0);
    return 0;
}

/*
 * Reset only the experiment energy accumulator.
 * All protocol counters, bootstrap records and security state remain intact.
 */
static int reset_energy_accounting(void)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(IV_A_ACTIVE_NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Energy reset NVS open failed: %s",
                 esp_err_to_name(err));
        return -1;
    }

    err = nvs_set_u64(handle, "energy_uj", 0ULL);

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    if (err == ESP_OK) {
        err = nvs_set_u8(
            handle,
            ENERGY_HISTORY_NVS_KEY,
            ENERGY_HISTORY_CLEAN
        );
    }

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Energy reset commit failed: %s",
                 esp_err_to_name(err));
        return -1;
    }

    energy_consumed_uj = 0ULL;
    energy_successful_sample_count = 0ULL;
    energy_last_sample_us = 0;
    energy_previous_power_w = 0.0;
    energy_accounting_fault = false;
    iv_g_last_energy_telemetry_us = 0;
    energy_last_persist_us = esp_timer_get_time();
    normalized_energy =
        IV_G_INITIAL_NORMALIZED_ENERGY;

    ESP_LOGW(TAG,
             "EXPERIMENT ENERGY RESET: energy_uj=0; other NVS records preserved");
    return 0;
}

/*
 * Startup reset gesture:
 * after normal boot, press BOOT (GPIO0) within fifteen seconds and
 * keep it pressed continuously for 1.5 seconds.
 */
static int check_experiment_energy_reset_button(void)
{
    const int64_t window_us = 15000000LL;
    const int64_t hold_us = 1500000LL;
    int64_t start_us = esp_timer_get_time();
    int64_t pressed_since_us = 0;

    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << GPIO_NUM_0),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE
    };

    esp_err_t err = gpio_config(&io_conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "BOOT button GPIO configuration failed: %s",
                 esp_err_to_name(err));
        return -1;
    }

    ESP_LOGI(TAG,
             "Energy reset window: press BOOT after startup and hold 1.5 s "
             "within the next 15 s");

    int previous_level = -1;

    while ((esp_timer_get_time() - start_us) < window_us) {
        int level = gpio_get_level(GPIO_NUM_0);
        int64_t now_us = esp_timer_get_time();

        if (level != previous_level) {
            ESP_LOGI(
                TAG,
                "BOOT_GPIO_DIAGNOSTIC: level=%d elapsed_ms=%lld",
                level,
                (long long)((now_us - start_us) / 1000LL)
            );
            previous_level = level;
        }

        if (level == 0) {
            if (pressed_since_us == 0) {
                pressed_since_us = now_us;
            } else if ((now_us - pressed_since_us) >= hold_us) {
                return reset_energy_accounting();
            }
        } else {
            pressed_since_us = 0;
        }

        vTaskDelay(pdMS_TO_TICKS(50));
    }

    ESP_LOGI(TAG, "No energy reset gesture detected; retaining NVS accumulator");
    return 0;
}

static int load_energy_accounting(void)
{
    nvs_handle_t handle;

    esp_err_t err =
        nvs_open(IV_A_ACTIVE_NVS_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        ESP_LOGE(
            TAG,
            "Energy NVS open failed: %s",
            esp_err_to_name(err)
        );
        return -1;
    }

    uint8_t history_state = ENERGY_HISTORY_OPEN;

    esp_err_t energy_status =
        nvs_get_u64(
            handle,
            "energy_uj",
            &energy_consumed_uj
        );

    esp_err_t history_status =
        nvs_get_u8(
            handle,
            ENERGY_HISTORY_NVS_KEY,
            &history_state
        );

    /*
     * A completely new experiment has no previous
     * energy counter or accounting-history marker.
     */
    if (energy_status == ESP_ERR_NVS_NOT_FOUND &&
        history_status == ESP_ERR_NVS_NOT_FOUND) {

        energy_consumed_uj = 0ULL;

        err = nvs_set_u64(
            handle,
            "energy_uj",
            energy_consumed_uj
        );

        if (err != ESP_OK) {
            goto load_error;
        }

        history_state = ENERGY_HISTORY_CLEAN;

    } else {

        if (energy_status != ESP_OK) {
            err = energy_status;
            goto load_error;
        }

        if (history_status == ESP_ERR_NVS_NOT_FOUND) {

            /*
             * Legacy accounting history has no
             * persistent completeness guarantee.
             */
            history_state = ENERGY_HISTORY_OPEN;

        } else if (history_status != ESP_OK) {

            err = history_status;
            goto load_error;
        }
    }

    if (history_state != ENERGY_HISTORY_CLEAN &&
        history_state != ENERGY_HISTORY_OPEN) {

        err = ESP_ERR_INVALID_STATE;
        goto load_error;
    }

    /*
     * A clean experiment must begin at zero consumed
     * energy. Reject inconsistent persistent records.
     */
    energy_accounting_fault =
        history_state != ENERGY_HISTORY_CLEAN ||
        energy_consumed_uj != 0ULL;

    /*
     * Reserve a persistent identifier for this valid
     * physical energy-accounting run.
     *
     * This identifier is independent of the cryptographic
     * boot counter and is never reset by the energy-reset
     * gesture.
     */
    if (!energy_accounting_fault) {

        uint64_t previous_run_id = 0ULL;

        err = nvs_get_u64(
            handle,
            ENERGY_RUN_NVS_KEY,
            &previous_run_id
        );

        if (err == ESP_ERR_NVS_NOT_FOUND) {
            previous_run_id = 0ULL;
        } else if (err != ESP_OK) {
            goto load_error;
        }

        if (previous_run_id == UINT64_MAX) {
            err = ESP_ERR_INVALID_STATE;
            goto load_error;
        }

        energy_run_id = previous_run_id + 1ULL;

        err = nvs_set_u64(
            handle,
            ENERGY_RUN_NVS_KEY,
            energy_run_id
        );

        if (err != ESP_OK) {
            goto load_error;
        }

        err = nvs_commit(handle);

        if (err != ESP_OK) {
            goto load_error;
        }
    }

    /*
     * Commit OPEN before permitting any valid physical
     * energy accounting or authenticated observation.
     *
     * This protects against unexpected reboot, power
     * interruption and uncommitted energy increments.
     */
    err = nvs_set_u8(
        handle,
        ENERGY_HISTORY_NVS_KEY,
        ENERGY_HISTORY_OPEN
    );

    if (err != ESP_OK) {
        goto load_error;
    }

    err = nvs_commit(handle);

    if (err != ESP_OK) {
        goto load_error;
    }

    nvs_close(handle);

    energy_last_persist_us = esp_timer_get_time();

    if (energy_accounting_fault) {

        ESP_LOGE(
            TAG,
            "Incomplete persistent energy history; "
            "explicit experiment energy reset required"
        );

    } else {

        ESP_LOGI(
            TAG,
            "New valid experiment accounting history opened"
        );
    }

    ESP_LOGI(
        TAG,
        "Loaded cumulative energy: %.6f J",
        (double)energy_consumed_uj / 1000000.0
    );

    return 0;

load_error:

    nvs_close(handle);

    energy_accounting_fault = true;

    ESP_LOGE(
        TAG,
        "Energy NVS load/init failed: %s",
        esp_err_to_name(err)
    );

    return -1;
}


static int initialize_energy_monitor(void)
{
    esp_err_t err = iv_a_energy_monitor_init(
        &energy_monitor,
        I2C_NUM_0,
        25, 26, 50000U,
        0.1f,
        2.0f
    );

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "INA219 initialization failed: %s",
                 esp_err_to_name(err));
        return -1;
    }

    energy_monitor_ready = true;
    if (load_energy_accounting() != 0) {
        iv_a_energy_monitor_deinit(&energy_monitor);
        energy_monitor_ready = false;
        return -1;
    }
    energy_last_sample_us = 0;

    ESP_LOGI(TAG,
             "INA219 initialized: SDA=25 SCL=26 address=0x40 I2C=50kHz "
             "shunt=0.1 ohm; nominal energy reference=26640 J");
    return 0;
}

/*
 * Publish a consistent energy snapshot.
 * No I2C, NVS or blocking operations occur inside the critical section.
 */
static void publish_energy_snapshot(
    float remaining,
    int64_t sampled_at_us,
    bool valid)
{
    portENTER_CRITICAL(&energy_snapshot_lock);

    energy_snapshot.remaining = remaining;
    energy_snapshot.sampled_at_us = sampled_at_us;

    energy_snapshot.cumulative_energy_uj =
        energy_consumed_uj;

    energy_snapshot.successful_sample_count =
        energy_successful_sample_count;

    energy_snapshot.valid = valid;

    portEXIT_CRITICAL(&energy_snapshot_lock);
}

/*
 * Retrieve a fresh, internally consistent accounting snapshot.
 *
 * The protocol task must never directly read the energy
 * integration task's mutable cumulative counters.
 */
static int read_full_energy_snapshot(
    iv_a_energy_snapshot_t *output)
{
    if (output == NULL) {
        return -1;
    }

    memset(output, 0, sizeof(*output));

    iv_a_energy_snapshot_t snapshot;

    portENTER_CRITICAL(&energy_snapshot_lock);
    snapshot = energy_snapshot;
    portEXIT_CRITICAL(&energy_snapshot_lock);

    const int64_t now_us = esp_timer_get_time();

    if (!snapshot.valid ||
        snapshot.sampled_at_us <= 0 ||
        snapshot.successful_sample_count == 0ULL ||
        now_us < snapshot.sampled_at_us ||
        now_us - snapshot.sampled_at_us >
            ENERGY_SNAPSHOT_MAX_AGE_US ||
        !isfinite(snapshot.remaining) ||
        snapshot.remaining < 0.0f ||
        snapshot.remaining > 1.0f) {
        return -1;
    }

    *output = snapshot;
    return 0;
}

/*
 * IV-G(c): Read-only physical batch snapshot adapter.
 *
 * The existing INA219 accounting task remains the
 * exclusive owner of physical sensor acquisition.
 *
 * The batch engine consumes only the published,
 * freshness-validated cumulative energy snapshot.
 *
 * The energy-run identifier is established during
 * startup and must remain immutable throughout
 * the lifetime of the measurement task.
 */

static int iv_g_batch_read_energy_snapshot(
    iv_g_batch_snapshot_t *output)
{
    if (output == NULL) {
        return -1;
    }

    memset(output, 0, sizeof(*output));

    const uint64_t run_id_before =
        energy_run_id;

    if (run_id_before == 0ULL) {
        return -1;
    }

    iv_a_energy_snapshot_t snapshot = {0};

    /*
     * Reuse the existing synchronized snapshot
     * reader and its freshness validation.
     */

    if (read_full_energy_snapshot(
            &snapshot
        ) != 0) {

        return -1;
    }

    const uint64_t run_id_after =
        energy_run_id;

    if (run_id_before != run_id_after ||
        run_id_after == 0ULL ||
        !snapshot.valid ||
        snapshot.sampled_at_us <= 0 ||
        snapshot.successful_sample_count == 0ULL) {

        return -1;
    }

    /*
     * Preserve the original physical observations
     * without resampling, interpolation or rounding.
     */

    output->energy_run_id =
        run_id_after;

    output->sampled_at_us =
        snapshot.sampled_at_us;

    output->cumulative_energy_uj =
        snapshot.cumulative_energy_uj;

    output->successful_sample_count =
        snapshot.successful_sample_count;

    output->valid = true;

    return 0;
}


/*
 * Preserve the existing controller observation interface.
 */
static int read_energy_snapshot(
    float *remaining,
    int64_t *sampled_at_us)
{
    if (remaining == NULL || sampled_at_us == NULL) {
        return -1;
    }

#if IV_G_CONTROLLED_ENERGY_ENABLED

    /*
     * Observe the controlled residual-energy input.
     * The observation timestamp is not an INA219
     * acquisition timestamp.
     *
     * No physical energy accounting is created.
     */
    const int64_t observed_at_us =
        esp_timer_get_time();

#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)

    /*
     * Use the same monotonic time origin as application
     * traffic accounting. Reconnection and recovery do
     * not restart the controlled-energy schedule.
     */
    if (!application_source_ready ||
        application_source_start_us <= 0 ||
        observed_at_us < application_source_start_us) {
        return -1;
    }

    const int64_t elapsed_us =
        observed_at_us - application_source_start_us;

    const float controlled_energy =
        elapsed_us < 300000000LL ? 0.90f :
        elapsed_us < 600000000LL ? 0.50f :
                                   0.20f;

#else

    const float controlled_energy =
        IV_G_INITIAL_NORMALIZED_ENERGY;

#endif

    if (!isfinite(controlled_energy) ||
        controlled_energy < 0.0f ||
        controlled_energy > 1.0f ||
        observed_at_us <= 0) {
        return -1;
    }

    *remaining = controlled_energy;
    *sampled_at_us = observed_at_us;

    return 0;

#else

    iv_a_energy_snapshot_t snapshot;

    if (read_full_energy_snapshot(&snapshot) != 0) {
        return -1;
    }

    *remaining = snapshot.remaining;
    *sampled_at_us = snapshot.sampled_at_us;

    return 0;

#endif
}


/*
 * IV-G(c): Operation-level measurement instrumentation.
 *
 * Timing boundaries are independent of INA219 sampling.
 * Energy differences describe the sampled device-energy
 * window, not isolated cryptographic operation energy.
 */

#define IV_G_MIN_ENERGY_SAMPLE_INTERVALS 10ULL

/*
 * IV-G(c): Computational accounting for executed operations.
 *
 * An unsuccessful cryptographic operation may still consume
 * processor cycles.
 *
 * Unexecuted components contribute no observed work.
 * Executed components with invalid observations make the
 * aggregate incomplete.
 */
typedef struct {
    int64_t observed_cycles;

    unsigned int executed_components;
    unsigned int valid_components;
    unsigned int invalid_components;

    bool valid;
} iv_g_executed_cycle_accounting_t;


static iv_g_executed_cycle_accounting_t
iv_g_account_executed_cycles(
    const iv_g_cycle_result_t *const *components,
    size_t component_count)
{
    iv_g_executed_cycle_accounting_t accounting = {
        .observed_cycles = 0,
        .executed_components = 0U,
        .valid_components = 0U,
        .invalid_components = 0U,
        .valid = true
    };

    if (components == NULL || component_count == 0U) {

        accounting.observed_cycles =
            IV_G_CYCLE_UNAVAILABLE;

        accounting.valid = false;

        return accounting;
    }

    for (size_t i = 0; i < component_count; ++i) {

        const iv_g_cycle_result_t *component =
            components[i];

        if (component == NULL) {

            accounting.valid = false;
            ++accounting.invalid_components;

            continue;
        }

        if (component->status ==
                IV_G_CYCLE_NOT_EXECUTED) {

            continue;
        }

        ++accounting.executed_components;

        if (!iv_g_cycle_result_valid(component)) {

            ++accounting.invalid_components;
            accounting.valid = false;

            continue;
        }

        if (
            component->cycles >
            INT64_MAX - accounting.observed_cycles
        ) {

            ++accounting.invalid_components;
            accounting.valid = false;

            continue;
        }

        accounting.observed_cycles +=
            component->cycles;

        ++accounting.valid_components;
    }

    if (!accounting.valid) {

        accounting.observed_cycles =
            IV_G_CYCLE_UNAVAILABLE;
    }

    return accounting;
}


/*
 * IV-G(c): Boot-local forward key-update accounting.
 *
 * These counters are owned by the device protocol task.
 * They are not cryptographic sequence numbers and are
 * never used for nonce generation or key derivation.
 *
 * Reconnection and partial rekey do not reset them.
 */
static uint64_t iv_g_key_update_attempt_count = 0ULL;

static uint64_t iv_g_key_update_commit_count = 0ULL;

static uint64_t iv_g_key_update_failure_count = 0ULL;


/*
 * IV-G(c): Boot-local reconciliation accounting.
 *
 * These counters describe executed protocol work.
 * They do not authorize recovery, replenish budgets,
 * generate nonces or modify cryptographic state.
 *
 * Owned exclusively by the protocol task.
 */
typedef struct {
    uint64_t invocations;
    uint64_t successful_reconciliations;
    uint64_t failed_reconciliations;

    uint64_t already_synchronized;

    uint64_t bounded_execution_invocations;
    uint64_t bounded_execution_successes;
    uint64_t bounded_execution_failures;

    uint64_t direct_partial_rekey_invocations;
    uint64_t fallback_partial_rekey_invocations;

} iv_g_recovery_accounting_t;

static iv_g_recovery_accounting_t
    iv_g_recovery_accounting = {0};


/*
 * Saturating diagnostic counters must never cause
 * a cryptographic operation to fail.
 */
static void iv_g_recovery_counter_increment(
    uint64_t *counter)
{
    if (counter != NULL &&
        *counter < UINT64_MAX) {

        ++(*counter);
    }
}


/*
 * Reconciliation execution paths.
 *
 * A path identifies the operation actually reached,
 * independently of the final reconciliation result.
 */
typedef enum {
    IV_G_RECOVERY_PATH_UNDETERMINED = 0,
    IV_G_RECOVERY_PATH_ALREADY_SYNCHRONIZED = 1,
    IV_G_RECOVERY_PATH_BOUNDED_REPLAY = 2,
    IV_G_RECOVERY_PATH_DIRECT_PARTIAL_REKEY = 3,
    IV_G_RECOVERY_PATH_FALLBACK_PARTIAL_REKEY = 4

} iv_g_recovery_path_t;


/*
 * IV-G(c): Boot-local cumulative recovery work.
 *
 * Independent of authenticated recovery budgets.
 * Owned exclusively by the protocol task.
 */
typedef struct {
    uint64_t measured_executions;
    uint64_t valid_requested_distances;
    uint64_t requested_missing_epochs;
    uint64_t replay_authorizations_consumed;

    uint64_t replay_callbacks_invoked;
    uint64_t replay_callbacks_succeeded;
    uint64_t replay_callbacks_failed;

    uint64_t reconstructed_epochs;
    uint64_t committed_epochs;
    uint64_t discarded_reconstructed_epochs;

    uint64_t candidate_verification_invocations;
    uint64_t candidate_verification_successes;
    uint64_t candidate_verification_failures;

    uint64_t candidate_commit_invocations;
    uint64_t candidate_commit_successes;
    uint64_t candidate_commit_failures;

    uint64_t rollback_callbacks_invoked;

    bool counter_overflow;

} iv_g_recovery_work_totals_t;

static iv_g_recovery_work_totals_t
    iv_g_recovery_work_totals = {0};


/*
 * Saturating diagnostic addition.
 * Overflow must not interrupt cryptographic execution.
 */
static void iv_g_recovery_work_add(
    uint64_t *destination,
    uint64_t increment)
{
    if (destination == NULL) {
        return;
    }

    if (increment > UINT64_MAX - *destination) {

        *destination = UINT64_MAX;

        iv_g_recovery_work_totals.counter_overflow =
            true;

        return;
    }

    *destination += increment;
}


/*
 * Accumulate exactly one completed bounded execution.
 */
static void iv_g_recovery_accumulate_work(
    const iv_g_recovery_work_measurement_t *work)
{
    if (work == NULL || !work->execution_entered) {
        return;
    }

    iv_g_recovery_work_totals_t *totals =
        &iv_g_recovery_work_totals;

    iv_g_recovery_work_add(
        &totals->measured_executions, 1ULL);

    if (work->requested_epochs_valid) {

        iv_g_recovery_work_add(
            &totals->valid_requested_distances,
            1ULL);

        iv_g_recovery_work_add(
            &totals->requested_missing_epochs,
            work->requested_missing_epochs);
    }

    iv_g_recovery_work_add(
        &totals->replay_authorizations_consumed,
        work->replay_authorization_consumed
            ? 1ULL : 0ULL);

    iv_g_recovery_work_add(
        &totals->replay_callbacks_invoked,
        work->replay_callbacks_invoked);

    iv_g_recovery_work_add(
        &totals->replay_callbacks_succeeded,
        work->replay_callbacks_succeeded);

    iv_g_recovery_work_add(
        &totals->replay_callbacks_failed,
        work->replay_callbacks_failed);

    iv_g_recovery_work_add(
        &totals->reconstructed_epochs,
        work->reconstructed_epochs);

    iv_g_recovery_work_add(
        &totals->committed_epochs,
        work->committed_epochs);

    iv_g_recovery_work_add(
        &totals->discarded_reconstructed_epochs,
        work->discarded_reconstructed_epochs);

    if (work->candidate_verification_invoked) {

        iv_g_recovery_work_add(
            &totals->candidate_verification_invocations,
            1ULL);

        if (work->candidate_verification_succeeded) {

            iv_g_recovery_work_add(
                &totals->candidate_verification_successes,
                1ULL);

        } else {

            iv_g_recovery_work_add(
                &totals->candidate_verification_failures,
                1ULL);
        }
    }

    if (work->candidate_commit_invoked) {

        iv_g_recovery_work_add(
            &totals->candidate_commit_invocations,
            1ULL);

        if (work->candidate_commit_succeeded) {

            iv_g_recovery_work_add(
                &totals->candidate_commit_successes,
                1ULL);

        } else {

            iv_g_recovery_work_add(
                &totals->candidate_commit_failures,
                1ULL);
        }
    }

    iv_g_recovery_work_add(
        &totals->rollback_callbacks_invoked,
        (uint64_t)work->rollback_callbacks_invoked);
}



typedef struct {
    int64_t started_at_us;
    int64_t ended_at_us;

    iv_a_energy_snapshot_t before;

    bool before_valid;
    bool active;
} iv_g_operation_measurement_t;


/*
 * IV-G(c): Completed operation observation.
 *
 * Contains only non-secret timing and physical energy
 * accounting metadata.
 *
 * Collection and publication are independent operations.
 * The structure can be copied by value into a deferred
 * telemetry record.
 */
typedef struct {
    int64_t started_at_us;
    int64_t ended_at_us;
    int64_t duration_us;

    iv_a_energy_snapshot_t before;
    iv_a_energy_snapshot_t after;

    bool before_valid;
    bool after_valid;
    bool timing_valid;

    uint64_t sample_intervals;
    uint64_t sampled_window_energy_uj;

    int64_t sampled_window_duration_us;

    bool sample_window_valid;
    bool sample_count_sufficient;

    bool captured;
} iv_g_operation_observation_t;


/*
 * IV-G(c): Deferred forward key-update telemetry.
 *
 * The record contains measurement metadata only.
 *
 * No cryptographic keys, seeds, plaintext, intermediate
 * cryptographic values or generator states are retained.
 *
 * All fields are copied by value. No pointer to a
 * protocol-task stack object is retained.
 */
typedef struct {
    uint64_t boot_counter;

    uint64_t attempt_id;

    uint64_t previous_epoch;
    uint64_t requested_epoch;
    uint64_t resulting_epoch;

    uint64_t control_interval_id;

    float whitening_probability;

    int operation_result;

    bool local_epoch_committed;

    int committed_whitening_decision;

    int candidate_whitening_selected;
    int candidate_whitening_applied;

    uint64_t attempt_count;
    uint64_t commit_count;
    uint64_t failure_count;

    iv_g_operation_observation_t operation;

    iv_g_key_component_measurement_t components;

    iv_g_cycle_result_t total_cycles;

    iv_g_executed_cycle_accounting_t aes_accounting;
    iv_g_executed_cycle_accounting_t kdf_accounting;

    bool aes_sequence_completed;
    bool kdf_sequence_completed;

    uint64_t queue_submitted_count;
    uint64_t queue_dropped_count;

    int64_t queued_at_us;

} iv_g_key_update_telemetry_t;


#define IV_G_KEY_TELEMETRY_QUEUE_LENGTH 8U

#define IV_G_KEY_TELEMETRY_STACK_BYTES 6144U

#define IV_G_KEY_TELEMETRY_TASK_PRIORITY 2U

#define IV_G_KEY_TELEMETRY_DIAGNOSTIC_PERIOD_US 1000000LL

#define IV_G_KEY_TELEMETRY_RECEIVE_TIMEOUT_MS 250U

/*
 * The queue is initialized once before the protocol task.
 *
 * Queue diagnostic counters are protected independently
 * of the cryptographic and physical energy state.
 */
static QueueHandle_t iv_g_key_telemetry_queue = NULL;

static portMUX_TYPE iv_g_key_telemetry_lock =
    portMUX_INITIALIZER_UNLOCKED;

static uint64_t iv_g_key_telemetry_submitted_count = 0ULL;

static uint64_t iv_g_key_telemetry_dropped_count = 0ULL;

/*
 * Immutable boot-local execution snapshot requested by the
 * protocol producer after the experimental transport stops.
 */
typedef struct {
    bool requested;
    uint64_t energy_run_id;
    uint64_t boot_counter;
    uint64_t attempt_count;
    uint64_t commit_count;
    uint64_t failure_count;
} iv_g_key_telemetry_finalization_t;

static iv_g_key_telemetry_finalization_t
    iv_g_key_telemetry_finalization = {0};




/*
 * Capture the latest available accounting snapshot before
 * establishing the operation timing boundary.
 */
static void iv_g_operation_measurement_begin(
    iv_g_operation_measurement_t *measurement)
{
    if (measurement == NULL) {
        return;
    }

    memset(measurement, 0, sizeof(*measurement));

    measurement->before_valid =
        read_full_energy_snapshot(
            &measurement->before
        ) == 0;

    measurement->started_at_us =
        esp_timer_get_time();

    measurement->active =
        measurement->started_at_us > 0;
}


/*
 * Capture the end timestamp before retrieving the latest
 * energy snapshot.
 *
 * Observation collection does not produce diagnostic
 * output, wait for new samples, modify protocol deadlines,
 * or deduct additional energy.
 *
 * Publication is performed through a separate interface.
 */
static bool iv_g_operation_measurement_capture(
    iv_g_operation_measurement_t *measurement,
    iv_g_operation_observation_t *observation)
{
    if (observation == NULL) {
        return false;
    }

    memset(observation, 0, sizeof(*observation));

    observation->duration_us = -1;

    observation->sampled_window_duration_us = -1;

    if (measurement == NULL ||
        !measurement->active) {

        return false;
    }

    /*
     * Capture the end timestamp before obtaining the
     * latest physical energy-accounting snapshot.
     */
    const int64_t ended_at_us =
        esp_timer_get_time();

    measurement->ended_at_us = ended_at_us;

    measurement->active = false;

    observation->started_at_us =
        measurement->started_at_us;

    observation->ended_at_us =
        ended_at_us;

    observation->before =
        measurement->before;

    observation->before_valid =
        measurement->before_valid;

    observation->after_valid =
        read_full_energy_snapshot(
            &observation->after
        ) == 0;

    observation->timing_valid =
        observation->started_at_us > 0 &&
        observation->ended_at_us >=
            observation->started_at_us;

    if (observation->timing_valid) {

        observation->duration_us =
            observation->ended_at_us -
            observation->started_at_us;
    }

    /*
     * Preserve the original sampled-window accounting.
     *
     * The available energy snapshots are not necessarily
     * aligned with the exact operation boundaries.
     */
    if (
        observation->timing_valid &&
        observation->before_valid &&
        observation->after_valid &&

        observation->before.sampled_at_us <=
            observation->started_at_us &&

        observation->after.sampled_at_us >
            observation->before.sampled_at_us &&

        observation->after.successful_sample_count >
            observation->before.successful_sample_count &&

        observation->after.cumulative_energy_uj >=
            observation->before.cumulative_energy_uj
    ) {

        observation->sample_window_valid = true;

        observation->sample_intervals =
            observation->after.successful_sample_count -
            observation->before.successful_sample_count;

        observation->sampled_window_energy_uj =
            observation->after.cumulative_energy_uj -
            observation->before.cumulative_energy_uj;

        observation->sampled_window_duration_us =
            observation->after.sampled_at_us -
            observation->before.sampled_at_us;

        observation->sample_count_sufficient =
            observation->sample_intervals >=
                IV_G_MIN_ENERGY_SAMPLE_INTERVALS;
    }

    observation->captured = true;

    return true;
}


/*
 * Publish a previously captured observation.
 *
 * This function never obtains another physical energy
 * snapshot and never changes the original timing boundary.
 *
 * An attempt identifier of zero indicates an operation
 * that is not associated with a forward key-update attempt.
 */
static void iv_g_operation_measurement_publish_correlated(
    const iv_g_operation_observation_t *observation,
    const char *operation,
    int operation_result,
    uint64_t observation_boot_counter,
    uint64_t key_update_attempt_id,
    uint64_t recovery_invocation_id)
{
    if (observation == NULL ||
        operation == NULL ||
        !observation->captured) {

        return;
    }

    ESP_LOGI(
        TAG,
        "IV_G_OPERATION_MEASUREMENT: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "key_update_attempt_id=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "operation=%s, "
        "operation_result=%d, "
        "operation_start_us=%" PRId64 ", "
        "operation_end_us=%" PRId64 ", "
        "operation_duration_us=%" PRId64 ", "
        "timing_valid=%u, "
        "before_snapshot_valid=%u, "
        "after_snapshot_valid=%u, "
        "before_sample_us=%" PRId64 ", "
        "after_sample_us=%" PRId64 ", "
        "before_energy_uj=%" PRIu64 ", "
        "after_energy_uj=%" PRIu64 ", "
        "before_sample_count=%" PRIu64 ", "
        "after_sample_count=%" PRIu64 ", "
        "sample_intervals=%" PRIu64 ", "
        "sampled_window_duration_us=%" PRId64 ", "
        "sampled_window_energy_uj=%" PRIu64 ", "
        "sample_window_valid=%u, "
        "sample_count_sufficient=%u, "
        "isolated_operation_energy_valid=0",
        CONFIG_DEVICE_ID,
        observation_boot_counter,
        key_update_attempt_id,
        recovery_invocation_id,
        operation,
        operation_result,
        observation->started_at_us,
        observation->ended_at_us,
        observation->duration_us,
        (unsigned int)observation->timing_valid,
        (unsigned int)observation->before_valid,
        (unsigned int)observation->after_valid,
        observation->before.sampled_at_us,
        observation->after.sampled_at_us,
        observation->before.cumulative_energy_uj,
        observation->after.cumulative_energy_uj,
        observation->before.successful_sample_count,
        observation->after.successful_sample_count,
        observation->sample_intervals,
        observation->sampled_window_duration_us,
        observation->sampled_window_energy_uj,
        (unsigned int)observation->sample_window_valid,
        (unsigned int)observation->sample_count_sufficient
    );
}

/*
 * Compatibility interface for ordinary operations
 * and forward key updates.
 *
 * A zero recovery identifier indicates that this
 * observation is not associated with recovery.
 */
static void iv_g_operation_measurement_publish(
    const iv_g_operation_observation_t *observation,
    const char *operation,
    int operation_result,
    uint64_t observation_boot_counter,
    uint64_t key_update_attempt_id)
{
    iv_g_operation_measurement_publish_correlated(
        observation,
        operation,
        operation_result,
        observation_boot_counter,
        key_update_attempt_id,
        0ULL
    );
}



/*
 * Compatibility interface for existing operation callers.
 *
 * Forward key-update instrumentation will subsequently
 * submit its captured observation to deferred telemetry.
 *
 * Other operation callers retain their existing
 * synchronous publication behaviour.
 */
static void iv_g_operation_measurement_end(
    iv_g_operation_measurement_t *measurement,
    const char *operation,
    int operation_result)
{
    if (measurement == NULL ||
        operation == NULL ||
        !measurement->active) {

        return;
    }

    iv_g_operation_observation_t observation = {0};

    if (!iv_g_operation_measurement_capture(
            measurement,
            &observation)) {

        return;
    }

    iv_g_operation_measurement_publish(
        &observation,
        operation,
        operation_result,
        boot_counter,
        0ULL
    );
}


/*
 * Allocate the bounded telemetry queue once.
 *
 * Allocation occurs during startup, not during an
 * individual cryptographic operation.
 */
static int iv_g_key_telemetry_queue_initialize(void)
{
    if (iv_g_key_telemetry_queue != NULL) {
        return 0;
    }

    iv_g_key_telemetry_queue =
        xQueueCreate(
            IV_G_KEY_TELEMETRY_QUEUE_LENGTH,
            sizeof(iv_g_key_update_telemetry_t)
        );

    if (iv_g_key_telemetry_queue == NULL) {
        return -1;
    }

    return 0;
}


/*
 * Submit one complete measurement record.
 *
 * This interface is called only by the device protocol
 * task. The queue consumer does not submit records.
 *
 * A full or unavailable queue never blocks the protocol
 * task and never changes the cryptographic result.
 */
static bool iv_g_key_telemetry_submit(
    iv_g_key_update_telemetry_t *record)
{
    if (record == NULL) {
        return false;
    }

    record->queued_at_us =
        esp_timer_get_time();

    /*
     * Capture prospective submission diagnostics.
     *
     * The producer is the sole writer of these counters.
     * The consumer may obtain protected snapshots.
     */
    portENTER_CRITICAL(&iv_g_key_telemetry_lock);

    record->queue_submitted_count =
        iv_g_key_telemetry_submitted_count;

    if (record->queue_submitted_count < UINT64_MAX) {
        ++record->queue_submitted_count;
    }

    record->queue_dropped_count =
        iv_g_key_telemetry_dropped_count;

    portEXIT_CRITICAL(&iv_g_key_telemetry_lock);

    BaseType_t submitted = pdFAIL;

    if (iv_g_key_telemetry_queue != NULL) {

        submitted = xQueueSend(
            iv_g_key_telemetry_queue,
            record,
            0
        );
    }

    portENTER_CRITICAL(&iv_g_key_telemetry_lock);

    if (submitted == pdPASS) {

        if (iv_g_key_telemetry_submitted_count <
                UINT64_MAX) {

            ++iv_g_key_telemetry_submitted_count;
        }

    } else {

        if (iv_g_key_telemetry_dropped_count <
                UINT64_MAX) {

            ++iv_g_key_telemetry_dropped_count;
        }
    }

    portEXIT_CRITICAL(&iv_g_key_telemetry_lock);

    return submitted == pdPASS;
}


/*
 * Obtain current queue diagnostics without modifying
 * the protocol state.
 *
 * This interface will be used by the independent
 * telemetry consumer task.
 */
static void iv_g_key_telemetry_read_counters(
    uint64_t *submitted_count,
    uint64_t *dropped_count)
{
    portENTER_CRITICAL(&iv_g_key_telemetry_lock);

    if (submitted_count != NULL) {

        *submitted_count =
            iv_g_key_telemetry_submitted_count;
    }

    if (dropped_count != NULL) {

        *dropped_count =
            iv_g_key_telemetry_dropped_count;
    }

    portEXIT_CRITICAL(&iv_g_key_telemetry_lock);
}


/*
 * Request final key telemetry after the last producer
 * submission. The shared consumer remains alive.
 */
static void iv_g_key_telemetry_request_finalization(
    uint64_t energy_run_id,
    uint64_t attempt_count,
    uint64_t commit_count,
    uint64_t failure_count)
{
    portENTER_CRITICAL(&iv_g_key_telemetry_lock);

    if (!iv_g_key_telemetry_finalization.requested) {

        iv_g_key_telemetry_finalization.energy_run_id =
            energy_run_id;

        iv_g_key_telemetry_finalization.boot_counter =
            boot_counter;

        iv_g_key_telemetry_finalization.attempt_count =
            attempt_count;

        iv_g_key_telemetry_finalization.commit_count =
            commit_count;

        iv_g_key_telemetry_finalization.failure_count =
            failure_count;

        iv_g_key_telemetry_finalization.requested = true;
    }

    portEXIT_CRITICAL(&iv_g_key_telemetry_lock);
}


static bool iv_g_key_telemetry_read_finalization(
    iv_g_key_telemetry_finalization_t *snapshot)
{
    if (snapshot == NULL) {
        return false;
    }

    portENTER_CRITICAL(&iv_g_key_telemetry_lock);

    const bool requested =
        iv_g_key_telemetry_finalization.requested;

    if (requested) {
        *snapshot = iv_g_key_telemetry_finalization;
    }

    portEXIT_CRITICAL(&iv_g_key_telemetry_lock);

    return requested;
}


/*
 * Publish one captured component observation.
 *
 * All measurements originate from the protocol task.
 * No cryptographic operation is repeated here.
 */
static void iv_g_key_telemetry_publish_component(
    const iv_g_key_update_telemetry_t *record,
    const char *component,
    int64_t duration_us,
    const iv_g_cycle_result_t *cycles)
{
    ESP_LOGI(
        TAG,
        "IV_G_KEY_COMPONENT_OBSERVATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "key_update_attempt_id=%" PRIu64 ", "
        "requested_epoch=%" PRIu64 ", "
        "control_interval_id=%" PRIu64 ", "
        "component=%s, "
        "duration_us=%" PRId64 ", "
        "duration_valid=%u, "
        "cycles=%" PRId64 ", "
        "cycle_status=%d, "
        "cycle_valid=%u, "
        "start_core=%d, "
        "end_core=%d, "
        "configured_cpu_frequency_mhz=%d, "
        "exclusive_cpu_cycles=0, "
        "isolated_energy_measured=0, "
        "operation_result=%d",
        CONFIG_DEVICE_ID,
        record->boot_counter,
        record->attempt_id,
        record->requested_epoch,
        record->control_interval_id,
        component,
        duration_us,
        (unsigned int)(duration_us >= 0),
        cycles->cycles,
        (int)cycles->status,
        (unsigned int)iv_g_cycle_result_valid(cycles),
        cycles->start_core,
        cycles->end_core,
        (int)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
        record->operation_result
    );
}


/*
 * Publish a complete captured forward key-update record.
 *
 * Parent and child observations are retained separately.
 * WHITENING_TOTAL and FORWARD_KEY_UPDATE_TOTAL overlap
 * their respective child components and must not be
 * added to those child measurements.
 */
static void iv_g_key_telemetry_publish_record(
    const iv_g_key_update_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    const int64_t publication_started_us =
        esp_timer_get_time();

    const int64_t queue_delay_us =
        record->queued_at_us > 0 &&
        publication_started_us >= record->queued_at_us
            ? publication_started_us -
                record->queued_at_us
            : -1;

    /*
     * Publish the captured physical energy observation.
     * Do not obtain another INA219 accounting snapshot.
     */
    iv_g_operation_measurement_publish(
        &record->operation,
        "FORWARD_KEY_UPDATE",
        record->operation_result,
        record->boot_counter,
        record->attempt_id
    );

    const iv_g_key_component_measurement_t *components =
        &record->components;

    const struct {
        const char *name;
        int64_t duration_us;
        const iv_g_cycle_result_t *cycles;
    } observations[] = {

        {
            "DRBG",
            components->drbg_us,
            &components->drbg_cycles
        },
        {
            "AUXILIARY",
            components->auxiliary_us,
            &components->auxiliary_cycles
        },
        {
            "CONDITIONING",
            components->conditioning_us,
            &components->conditioning_cycles
        },
        {
            "WHITENING_TOTAL",
            components->whitening_total_us,
            &components->whitening_total_cycles
        },
        {
            "WHITENING_DECISION",
            components->whitening.decision_us,
            &components->whitening.decision_cycles
        },
        {
            "AES_KEY_SETUP",
            components->whitening.aes_key_setup_us,
            &components->whitening.aes_key_setup_cycles
        },
        {
            "AES_CTR",
            components->whitening.aes_ctr_us,
            &components->whitening.aes_ctr_cycles
        },
        {
            "WHITENING_XOR",
            components->whitening.xor_us,
            &components->whitening.xor_cycles
        },
        {
            "TEMPORARY_KDF",
            components->temporary_kdf_us,
            &components->temporary_kdf_cycles
        },
        {
            "SESSION_KDF",
            components->session_kdf_us,
            &components->session_kdf_cycles
        },
        {
            "OPERATIONAL_KDF",
            components->operational_kdf_us,
            &components->operational_kdf_cycles
        },
        {
            "FORWARD_KEY_UPDATE_TOTAL",
            record->operation.duration_us,
            &record->total_cycles
        }
    };

    for (
        size_t i = 0;
        i < sizeof(observations) /
            sizeof(observations[0]);
        ++i
    ) {

        iv_g_key_telemetry_publish_component(
            record,
            observations[i].name,
            observations[i].duration_us,
            observations[i].cycles
        );
    }

    /*
     * Publish executed AES and KDF work independently
     * of successful local epoch commitment.
     */
    ESP_LOGI(
        TAG,
        "IV_G_KEY_DEFERRED_CYCLE_SUMMARY: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "key_update_attempt_id=%" PRIu64 ", "
        "requested_epoch=%" PRIu64 ", "
        "control_interval_id=%" PRIu64 ", "
        "whitening_probability=%.1f, "
        "aes_selected=%d, "
        "aes_success=%d, "
        "aes_cycles=%" PRId64 ", "
        "aes_cycles_valid=%u, "
        "aes_executed_components=%u, "
        "aes_valid_components=%u, "
        "aes_invalid_components=%u, "
        "aes_sequence_completed=%u, "
        "kdf_cycles=%" PRId64 ", "
        "kdf_cycles_valid=%u, "
        "kdf_executed_components=%u, "
        "kdf_valid_components=%u, "
        "kdf_invalid_components=%u, "
        "kdf_sequence_completed=%u, "
        "total_cycles=%" PRId64 ", "
        "total_cycles_valid=%u, "
        "processor_cycle_instrumentation_enabled=1, "
        "exclusive_cpu_cycles=0, "
        "energy_coefficients_calibrated=0, "
        "isolated_energy_measured=0",
        CONFIG_DEVICE_ID,
        record->boot_counter,
        record->attempt_id,
        record->requested_epoch,
        record->control_interval_id,
        (double)record->whitening_probability,
        components->whitening.aes_selected,
        components->whitening.aes_success,
        record->aes_accounting.observed_cycles,
        (unsigned int)record->aes_accounting.valid,
        record->aes_accounting.executed_components,
        record->aes_accounting.valid_components,
        record->aes_accounting.invalid_components,
        (unsigned int)record->aes_sequence_completed,
        record->kdf_accounting.observed_cycles,
        (unsigned int)record->kdf_accounting.valid,
        record->kdf_accounting.executed_components,
        record->kdf_accounting.valid_components,
        record->kdf_accounting.invalid_components,
        (unsigned int)record->kdf_sequence_completed,
        record->total_cycles.cycles,
        (unsigned int)iv_g_cycle_result_valid(
            &record->total_cycles
        )
    );

    /*
     * Publish the original execution and commitment
     * outcomes captured by the protocol task.
     */
    ESP_LOGI(
        TAG,
        "IV_G_KEY_DEFERRED_EXECUTION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "key_update_attempt_id=%" PRIu64 ", "
        "previous_epoch=%" PRIu64 ", "
        "requested_epoch=%" PRIu64 ", "
        "resulting_epoch=%" PRIu64 ", "
        "control_interval_id=%" PRIu64 ", "
        "whitening_probability=%.1f, "
        "committed_whitening_decision=%d, "
        "candidate_whitening_selected=%d, "
        "candidate_whitening_applied=%d, "
        "operation_start_us=%" PRId64 ", "
        "operation_end_us=%" PRId64 ", "
        "operation_duration_us=%" PRId64 ", "
        "timing_valid=%u, "
        "observation_captured=%u, "
        "operation_result=%d, "
        "local_epoch_committed=%u, "
        "attempt_count=%" PRIu64 ", "
        "commit_count=%" PRIu64 ", "
        "failure_count=%" PRIu64 ", "
        "queue_submitted_count=%" PRIu64 ", "
        "queue_dropped_count=%" PRIu64 ", "
        "queued_at_us=%" PRId64 ", "
        "publication_started_us=%" PRId64 ", "
        "queue_delay_us=%" PRId64,
        CONFIG_DEVICE_ID,
        record->boot_counter,
        record->attempt_id,
        record->previous_epoch,
        record->requested_epoch,
        record->resulting_epoch,
        record->control_interval_id,
        (double)record->whitening_probability,
        record->committed_whitening_decision,
        record->candidate_whitening_selected,
        record->candidate_whitening_applied,
        record->operation.started_at_us,
        record->operation.ended_at_us,
        record->operation.duration_us,
        (unsigned int)record->operation.timing_valid,
        (unsigned int)record->operation.captured,
        record->operation_result,
        (unsigned int)record->local_epoch_committed,
        record->attempt_count,
        record->commit_count,
        record->failure_count,
        record->queue_submitted_count,
        record->queue_dropped_count,
        record->queued_at_us,
        publication_started_us,
        queue_delay_us
    );
}


/*
 * Independent, lower-priority telemetry consumer.
 *
 * The consumer never modifies cryptographic state,
 * runtime deadlines or residual-energy accounting.
 */
/*
 * Both telemetry queues are serviced by the same task.
 *
 * Poll only when neither queue has available work.
 */
#define IV_G_SHARED_TELEMETRY_IDLE_DELAY_MS 20U





static void iv_g_key_telemetry_task(void *argument);


/*
 * Start deferred telemetry before the protocol producer.
 *
 * Startup failure disables deferred publication rather
 * than preventing cryptographic protocol operation.
 *
 * The producer will account unavailable-queue submissions
 * as dropped records.
 */
static int iv_g_key_telemetry_start(void);


/* Integrate measured load energy against a nominal reference budget. */
/*
 * Emit an explicit accounting discontinuity.
 *
 * No residual-energy value is reported because an
 * incomplete history cannot establish valid remaining
 * energy.
 */
static void report_energy_accounting_invalidation(
    const char *reason)
{
    ESP_LOGW(
        TAG,
        "IV_G_ENERGY_ACCOUNTING: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "sampled_at_us=%" PRId64 ", "
        "measurement_valid=0, "
        "fault_reason=%s",
        CONFIG_DEVICE_ID,
        energy_run_id,
        esp_timer_get_time(),
        reason
    );
}


static int update_energy_measurement(void)
{
    if (!energy_monitor_ready) {
        return -1;
    }

    iv_a_energy_sample_t sample = {0};

    /*
     * Measure the complete INA219 acquisition duration,
     * including conversion polling and register reads.
     */
    int64_t acquisition_start_us = esp_timer_get_time();

    esp_err_t err =
        iv_a_energy_monitor_read(&energy_monitor, &sample);

    int64_t acquisition_end_us = esp_timer_get_time();

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "INA219 measurement failed: %s",
                 esp_err_to_name(err));
        return -1;
    }

    if (acquisition_start_us <= 0 ||
        acquisition_end_us <= acquisition_start_us) {
        ESP_LOGE(TAG, "Invalid INA219 acquisition timestamps");
        return -1;
    }

    int64_t acquisition_duration_us =
        acquisition_end_us - acquisition_start_us;

    if (acquisition_duration_us >=
        ENERGY_MAX_ACQUISITION_US) {
        ESP_LOGE(
            TAG,
            "INA219 acquisition deadline exceeded: "
            "duration_us=%" PRId64 ", limit_us=%" PRId64,
            acquisition_duration_us,
            ENERGY_MAX_ACQUISITION_US
        );
        return -1;
    }

    int64_t now_us = acquisition_end_us;

    double measured_power_w =
        (double)sample.power_mw / 1000.0;

    /*
     * The experiment measures positive load consumption.
     * Invalid readings must not enter the energy accumulator.
     */
    if (!isfinite(measured_power_w) ||
        !isfinite(sample.current_ma) ||
        measured_power_w < 0.0 ||
        sample.current_ma < 0.0f ||
        sample.bus_voltage_mv == 0U ||
        (sample.raw_bus_voltage & 0x0001U) != 0U) {
        ESP_LOGE(TAG, "Invalid INA219 measurement");
        return -1;
    }

    /*
     * Diagnostic sensor acquisition may continue after
     * a fault, but incomplete energy history must never
     * be extended or reported as valid accounting.
     */
    if (energy_accounting_fault) {

        publish_energy_snapshot(
            0.0f,
            0,
            false
        );

        ESP_LOGD(
            TAG,
            "INA219 diagnostic only: bus=%lu mV "
            "current=%.3f mA power=%.3f mW",
            (unsigned long)sample.bus_voltage_mv,
            (double)sample.current_ma,
            (double)sample.power_mw
        );

        return 0;
    }

    if (energy_last_sample_us > 0) {

        if (now_us <= energy_last_sample_us) {
            ESP_LOGE(TAG, "Invalid energy sampling timestamp");
            return -1;
        }

        int64_t elapsed_us =
            now_us - energy_last_sample_us;

        /*
         * Do not silently integrate across an excessive
         * unobserved measurement gap.
         */
        if (elapsed_us > ENERGY_MAX_SAMPLE_GAP_US) {
            ESP_LOGE(TAG, "Excessive energy sampling gap");
            return -1;
        }

        /*
         * Trapezoidal integration:
         *
         * E[k] = E[k-1] +
         *        0.5 * (P[k-1] + P[k]) * elapsed_time.
         *
         * Watts multiplied by microseconds gives microjoules.
         */
        double average_power_w =
            0.5 * (energy_previous_power_w +
                   measured_power_w);

        double delta_energy_uj =
            average_power_w * (double)elapsed_us;

        double rounded_delta =
            floor(delta_energy_uj + 0.5);

        /*
         * Check the floating-point range before converting
         * to uint64_t, then check integer addition separately.
         */
        if (!isfinite(rounded_delta) ||
            rounded_delta < 0.0 ||
            rounded_delta >= 18446744073709551616.0) {
            ESP_LOGE(TAG, "Invalid energy increment");
            return -1;
        }

        uint64_t increment_uj = (uint64_t)rounded_delta;

        if (increment_uj > UINT64_MAX - energy_consumed_uj) {
            ESP_LOGE(TAG, "Cumulative energy counter overflow");
            return -1;
        }

        energy_consumed_uj += increment_uj;
    }

    energy_previous_power_w = measured_power_w;
    energy_last_sample_us = now_us;

    double consumed_j =
        (double)energy_consumed_uj / 1000000.0;

    /*
     * Apply the configured initial residual energy.
     * consumed_j remains exclusively INA219-measured energy.
     */
    normalized_energy =
        (float)(
            (double)IV_G_INITIAL_ENERGY_PERCENT / 100.0 -
            consumed_j / ENERGY_REFERENCE_BUDGET_J
        );

    if (normalized_energy < 0.0f) {
        normalized_energy = 0.0f;
    }

    if (normalized_energy > 1.0f) {
        normalized_energy = 1.0f;
    }

    /*
     * Persistence remains owned by the same energy task.
     */
    if (now_us - energy_last_persist_us >=
        ENERGY_PERSIST_INTERVAL_US) {

        if (persist_energy_accounting() != 0) {
            return -1;
        }
    }

    /*
     * Count only successfully accounted samples.
     * An invalid accounting history must not be represented
     * as a valid operation-level measurement.
     */
    if (!energy_accounting_fault) {

        if (energy_successful_sample_count == UINT64_MAX) {
            ESP_LOGE(TAG, "Energy sample counter exhausted");
            return -1;
        }

        energy_successful_sample_count++;
    }

    publish_energy_snapshot(
        normalized_energy,
        now_us,
        !energy_accounting_fault
    );

    /*
     * Publish cumulative measured energy without assigning
     * individual samples to short cryptographic operations.
     *
     * The energy task exclusively owns the cumulative counter
     * and the telemetry timestamp.
     */
    if (
        !energy_accounting_fault &&
        now_us > 0 &&
        (
            iv_g_last_energy_telemetry_us == 0 ||
            (
                now_us >= iv_g_last_energy_telemetry_us &&
                now_us - iv_g_last_energy_telemetry_us >=
                    IV_G_ENERGY_TELEMETRY_INTERVAL_US
            )
        )
    ) {

        iv_g_last_energy_telemetry_us = now_us;

        ESP_LOGI(
            TAG,
            "IV_G_ENERGY_ACCOUNTING: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "sampled_at_us=%" PRId64 ", "
            "cumulative_energy_uj=%" PRIu64 ", "
            "cumulative_energy_j=%.6f, "
            "initial_normalized_energy=%.6f, "
            "normalized_energy=%.6f, "
            "sample_power_mw=%.3f, "
            "acquisition_duration_us=%" PRId64 ", "
            "acquisition_limit_us=%" PRId64 ", "
            "reference_budget_j=%.3f, "
            "measurement_valid=1",
            CONFIG_DEVICE_ID,
            energy_run_id,
            now_us,
            energy_consumed_uj,
            consumed_j,
            (double)IV_G_INITIAL_ENERGY_PERCENT / 100.0,
            (double)normalized_energy,
            (double)sample.power_mw,
            acquisition_duration_us,
            (int64_t)ENERGY_MAX_ACQUISITION_US,
            ENERGY_REFERENCE_BUDGET_J
        );
    }

    ESP_LOGD(TAG,
             "INA219: bus=%lu mV current=%.3f mA "
             "power=%.3f mW consumed_energy=%.6f J "
             "normalized_budget=%.4f",
             (unsigned long)sample.bus_voltage_mv,
             (double)sample.current_ma,
             (double)sample.power_mw,
             consumed_j,
             (double)normalized_energy);

    return 0;
}

/*
 * Independent physical energy measurement task.
 *
 * Continues sampling regardless of application traffic,
 * network availability or cryptographic protocol state.
 */
static void energy_monitor_task(void *argument)
{
    (void)argument;

    TickType_t period_ticks =
        pdMS_TO_TICKS(ENERGY_SAMPLE_PERIOD_MS);

    if (period_ticks == 0U) {
        period_ticks = 1U;
    }

    TickType_t last_wake = xTaskGetTickCount();

    for (;;) {

        if (update_energy_measurement() != 0) {

            if (!energy_accounting_fault) {
                ESP_LOGE(TAG,
                         "Energy accounting fault latched; "
                         "valid energy telemetry disabled");

                report_energy_accounting_invalidation(
                    "runtime_measurement_failure"
                );
            }

            /*
             * A missing measurement interval cannot be
             * reconstructed reliably from subsequent samples.
             * Keep accounting invalid until an explicit
             * experiment reset. The persistent OPEN marker
             * also prevents acceptance after reboot.
             */
            energy_accounting_fault = true;

            publish_energy_snapshot(
                0.0f,
                0,
                false
            );

            /*
             * Resume diagnostic sampling only.
             * Do not extend the invalid energy accumulator.
             */
            energy_last_sample_us = 0;
            energy_previous_power_w = 0.0;

            last_wake = xTaskGetTickCount();
        }

        vTaskDelayUntil(&last_wake, period_ticks);
    }
}

/*
 * Start the deterministic application source once per boot.
 *
 * Reconnection and cryptographic recovery must not restart
 * the application arrival clock or transmission limiter.
 */
static int initialize_application_source(void)
{
    if (application_source_ready) {
        return -1;
    }

    int64_t now_us = esp_timer_get_time();

    if (now_us <= 0) {
        return -1;
    }

    application_source_start_us = now_us;

    application_generated_total = 0ULL;
    application_admitted_total = 0ULL;
    application_discarded_total = 0ULL;

    application_tx_attempt_total = 0ULL;
    application_tx_completed_total = 0ULL;

    application_retry_attempt_total = 0ULL;
    application_retry_completed_total = 0ULL;

    application_ack_success_total = 0ULL;
    application_ack_rejected_total = 0ULL;

    iv_g_last_traffic_telemetry_us = 0;

    application_observed_arrival = 0ULL;
    application_last_tx_us = 0;

    offered_traffic_pps = 0.0f;
    application_source_ready = true;

    ESP_LOGI(TAG,
             "Independent application source initialized: %u pps",
             (unsigned int)CONFIG_APP_OFFERED_LOAD_PPS);

    return 0;
}

/*
 * Count logical application arrivals independently of the
 * network, controller mode and transmission outcome.
 *
 * For the supported deterministic traffic profiles:
 *
 * N(t) = floor((t - t0) * lambda_off).
 *
 * Every completed one-second observation window contains
 * exactly lambda_off logical application arrivals.
 */
/*
 * A complete observation window establishes measurement
 * readiness independently of the measured offered rate.
 */
static bool offered_traffic_observation_ready(void)
{
    if (!application_source_ready) {
        return false;
    }

    const int64_t now_us = esp_timer_get_time();

    if (now_us < application_source_start_us) {
        return false;
    }

    return (
        now_us - application_source_start_us
        >= APP_TRAFFIC_SECOND_US
    );
}

/*
 * IV-G: publish cumulative application traffic accounting.
 *
 * Called only from the application protocol task, which
 * owns the traffic counters. No independent task reads
 * or modifies these counters.
 */
static void iv_g_publish_traffic_accounting(
    int64_t now_us,
    bool force)
{
    if (!application_source_ready || now_us <= 0) {
        return;
    }

    if (
        iv_g_last_traffic_telemetry_us != 0 &&
        now_us < iv_g_last_traffic_telemetry_us
    ) {
        return;
    }

    if (
        !force &&
        iv_g_last_traffic_telemetry_us != 0 &&
        now_us - iv_g_last_traffic_telemetry_us <
            IV_G_TRAFFIC_TELEMETRY_INTERVAL_US
    ) {
        return;
    }

    iv_g_last_traffic_telemetry_us = now_us;

    ESP_LOGI(
        TAG,
        "IV_G_TRAFFIC_ACCOUNTING: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
        "experimental_udp=1, "
        "payload_bytes=%u, "
        "configured_loss_percent=%u, "
#else
        "experimental_udp=0, "
#endif
        "configured_offered_load_pps=%u, "
        "sampled_at_us=%" PRId64 ", "
        "source_start_us=%" PRId64 ", "
        "offered_observed_at_us=%" PRId64 ", "
        "offered_pps=%.3f, "
        "generated=%" PRIu64 ", "
        "admitted=%" PRIu64 ", "
        "discarded=%" PRIu64 ", "
        "initial_tx_attempts=%" PRIu64 ", "
        "initial_tx_completed=%" PRIu64 ", "
        "retry_attempts=%" PRIu64 ", "
        "retry_completed=%" PRIu64 ", "
        "ack_ok=%" PRIu64 ", "
        "ack_non_ok=%" PRIu64 ", "
        "last_initial_tx_us=%" PRId64 ", "
        "forced_snapshot=%u",
        CONFIG_DEVICE_ID,
        energy_run_id,
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
        (unsigned int)CONFIG_IV_G_EXPERIMENTAL_PAYLOAD_BYTES,
        (unsigned int)CONFIG_IV_G_EXPERIMENTAL_LOSS_PERCENT,
#endif
        (unsigned int)CONFIG_APP_OFFERED_LOAD_PPS,
        now_us,
        application_source_start_us,
        offered_traffic_sampled_at_us,
        (double)offered_traffic_pps,
        application_generated_total,
        application_admitted_total,
        application_discarded_total,
        application_tx_attempt_total,
        application_tx_completed_total,
        application_retry_attempt_total,
        application_retry_completed_total,
        application_ack_success_total,
        application_ack_rejected_total,
        application_last_tx_us,
        force ? 1U : 0U
    );
}


static int update_offered_traffic_rate(void)
{
    if (!application_source_ready) {
        return -1;
    }

    int64_t now_us = esp_timer_get_time();

    if (now_us < application_source_start_us) {
        return -1;
    }

    uint64_t elapsed_us =
        (uint64_t)(now_us - application_source_start_us);

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

    const uint64_t experimental_duration_us =
        (uint64_t)CONFIG_IV_G_EXPERIMENTAL_DURATION_S *
        1000000ULL;

    /*
     * Logical arrivals belong exclusively to the
     * configured experimental observation interval.
     *
     * Transaction completion and transport cleanup
     * must not generate additional arrivals.
     */
    if (elapsed_us > experimental_duration_us) {
        elapsed_us = experimental_duration_us;
    }

#endif

    const uint64_t rate =
        (uint64_t)CONFIG_APP_OFFERED_LOAD_PPS;

    const uint64_t second_us =
        (uint64_t)APP_TRAFFIC_SECOND_US;

    uint64_t complete_seconds = elapsed_us / second_us;
    uint64_t remaining_us = elapsed_us % second_us;

    if (rate != 0ULL &&
        complete_seconds > UINT64_MAX / rate) {
        return -1;
    }

    uint64_t complete_arrivals = complete_seconds * rate;

    uint64_t fractional_arrivals =
        (remaining_us * rate) / second_us;

    if (fractional_arrivals >
        UINT64_MAX - complete_arrivals) {
        return -1;
    }

    uint64_t generated =
        complete_arrivals + fractional_arrivals;

    if (generated < application_generated_total) {
        return -1;
    }

    application_generated_total = generated;

    /*
     * Do not estimate traffic from a partially observed
     * startup window.
     */
    if (complete_seconds == 0ULL) {
        offered_traffic_pps = 0.0f;
        offered_traffic_sampled_at_us = 0;
        return 0;
    }

    /*
     * Arrival count over completed observation windows.
     * This is the deterministic offered application rate,
     * not the admitted or delivered packet rate.
     */
    offered_traffic_pps =
        (float)((double)complete_arrivals /
                (double)complete_seconds);

    /*
     * Timestamp the completed observation window, not
     * the invocation time of this function.
     */
    offered_traffic_sampled_at_us =
        now_us - (int64_t)remaining_us;

    if (offered_traffic_sampled_at_us <= 0 ||
        offered_traffic_sampled_at_us > now_us) {
        offered_traffic_sampled_at_us = 0;
        return -1;
    }

    iv_g_publish_traffic_accounting(now_us, false);

    return 0;
}

/*
 * Determine the effective permitted application rate.
 *
 * lambda_eff = min(lambda_off, lambda_limit).
 */
static int effective_application_rate(void)
{
    if (tx_limit_pps != 1 &&
        tx_limit_pps != 2 &&
        tx_limit_pps != 5) {
        return -1;
    }

    const int offered = CONFIG_APP_OFFERED_LOAD_PPS;

    return offered < tx_limit_pps
        ? offered
        : tx_limit_pps;
}

/*
 * Wait for an independent application arrival and an
 * available transmission opportunity.
 *
 * At most one logical arrival is retained for admission.
 * Earlier arrivals are discarded rather than transmitted
 * as a burst after network delays or recovery.
 */
/*
 * Hardware controller observation interval.
 *
 * This matches the configured desktop controller interval
 * of 10 seconds. It is independent of application traffic
 * and the adaptive key-update interval.
 */
/*
 * The controller supplies authenticated configuration validity.
 * A short retry delay prevents a tight refresh loop near
 * an interval boundary.
 */
#define IV_G_CONFIG_REFRESH_RETRY_MS 10U

#define IV_G_ADMISSION_APPLICATION 0
#define IV_G_ADMISSION_CONTROL_DUE 1
#define IV_G_ADMISSION_KEY_UPDATE_DUE 2
#define IV_G_ADMISSION_FAILURE (-1)

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

#define IV_G_ADMISSION_EXPERIMENT_COMPLETE 3
#define IV_G_DATA_PLANE_EXPERIMENT_COMPLETE 1

static int64_t iv_g_experimental_deadline_us(void)
{
    if (!application_source_ready ||
        application_source_start_us <= 0) {
        return 0;
    }

    const int64_t duration_us =
        (int64_t)CONFIG_IV_G_EXPERIMENTAL_DURATION_S *
        1000000LL;

    if (duration_us <= 0 ||
        application_source_start_us >
            INT64_MAX - duration_us) {
        return 0;
    }

    return application_source_start_us + duration_us;
}

#endif

/*
 * A conservative local deadline may precede the authoritative
 * controller deadline. Bound repeated early CONTROL requests.
 */
#define IV_G_KEY_REFRESH_RETRY_MS 100U
#define IV_G_MAX_KEY_REFRESH_ATTEMPTS 20U

static bool runtime_application_sync_ready(void);

static int iv_g_application_deadline_status(
    int64_t control_deadline_us,
    int64_t key_deadline_us)
{
    if (
        control_deadline_us <= 0 ||
        key_deadline_us <= 0
    ) {
        return IV_G_ADMISSION_FAILURE;
    }

    if (!runtime_application_sync_ready()) {
        return IV_G_ADMISSION_FAILURE;
    }

    const int64_t now_us = esp_timer_get_time();

    if (now_us < 0) {
        return IV_G_ADMISSION_FAILURE;
    }

    /*
     * Key expiry has priority when both deadlines
     * have expired.
     */
    if (now_us >= key_deadline_us) {
        return IV_G_ADMISSION_KEY_UPDATE_DUE;
    }

    if (now_us >= control_deadline_us) {
        return IV_G_ADMISSION_CONTROL_DUE;
    }

    return IV_G_ADMISSION_APPLICATION;
}


static int wait_for_application_admission(
    int64_t control_deadline_us,
    int64_t key_deadline_us)
{
    if (
        control_deadline_us <= 0 ||
        key_deadline_us <= 0
    ) {
        return IV_G_ADMISSION_FAILURE;
    }

    while (sock_fd >= 0) {

        if (!runtime_application_sync_ready()) {
            return IV_G_ADMISSION_FAILURE;
        }

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        const int64_t experiment_deadline_us =
            iv_g_experimental_deadline_us();

        if (experiment_deadline_us <= 0) {
            return IV_G_ADMISSION_FAILURE;
        }

        if (esp_timer_get_time() >=
            experiment_deadline_us) {
            return IV_G_ADMISSION_EXPERIMENT_COMPLETE;
        }

#endif

        if (update_offered_traffic_rate() != 0) {
            return IV_G_ADMISSION_FAILURE;
        }

        /*
         * Periodic controller coordination has priority.
         * Returning here does not consume an application
         * arrival or modify application admission counters.
         */
        const int deadline_status =
            iv_g_application_deadline_status(
                control_deadline_us,
                key_deadline_us);

        if (deadline_status != IV_G_ADMISSION_APPLICATION) {
            return deadline_status;
        }

        int effective_rate = effective_application_rate();

        if (effective_rate <= 0) {

            /*
             * No application transmission is currently
             * eligible. Periodic control remains active.
             */
            TickType_t idle_ticks =
                pdMS_TO_TICKS(10U);

            if (idle_ticks == 0U) {
                idle_ticks = 1U;
            }

            vTaskDelay(idle_ticks);
            continue;
        }

        int64_t now_us = esp_timer_get_time();

        if (now_us >= key_deadline_us) {
            return IV_G_ADMISSION_KEY_UPDATE_DUE;
        }

        if (now_us >= control_deadline_us) {
            return IV_G_ADMISSION_CONTROL_DUE;
        }

        int64_t minimum_interval_us =
            (APP_TRAFFIC_SECOND_US +
             effective_rate - 1) / effective_rate;

        bool arrival_available =
            application_generated_total >
            application_observed_arrival;

        bool transmission_available =
            application_last_tx_us == 0 ||
            (now_us >= application_last_tx_us &&
             now_us - application_last_tx_us >=
                minimum_interval_us);

        /*
         * Require at least one complete traffic observation
         * window before reporting the offered rate.
         */
        if (offered_traffic_pps > 0.0f &&
            arrival_available &&
            transmission_available) {

            const int final_deadline_status =
                iv_g_application_deadline_status(
                    control_deadline_us,
                    key_deadline_us);

            if (
                final_deadline_status !=
                    IV_G_ADMISSION_APPLICATION
            ) {
                return final_deadline_status;
            }

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

            if (esp_timer_get_time() >=
                experiment_deadline_us) {
                return IV_G_ADMISSION_EXPERIMENT_COMPLETE;
            }

#endif

            uint64_t pending_arrivals =
                application_generated_total -
                application_observed_arrival;

            uint64_t discarded = pending_arrivals - 1ULL;

            if (discarded >
                UINT64_MAX - application_discarded_total ||
                application_admitted_total == UINT64_MAX) {
                return -1;
            }

            application_discarded_total += discarded;
            application_admitted_total++;

            application_observed_arrival =
                application_generated_total;

            ESP_LOGD(TAG,
                     "Application admission: offered=%.3f "
                     "effective=%d generated=%llu "
                     "admitted=%llu discarded=%llu",
                     (double)offered_traffic_pps,
                     effective_rate,
                     (unsigned long long)
                         application_generated_total,
                     (unsigned long long)
                         application_admitted_total,
                     (unsigned long long)
                         application_discarded_total);

            return 0;
        }

        TickType_t delay_ticks = pdMS_TO_TICKS(10U);

        if (delay_ticks == 0U) {
            delay_ticks = 1U;
        }

        vTaskDelay(delay_ticks);
    }

    return -1;
}

/*
 * Update runtime synchronization state.
 *
 * This helper records state transitions only. It does not
 * authorize recovery, modify cryptographic state, or replenish
 * recovery budgets.
 */
static void set_runtime_sync_state(
    iv_g_sync_state_t next_state,
    const char *reason)
{
    if (next_state != IV_G_SYNC_SYNCED &&
        next_state != IV_G_SYNC_DEGRADED &&
        next_state != IV_G_SYNC_UNSYNC) {
        next_state = IV_G_SYNC_UNSYNC;
    }

    if (runtime_sync_state == next_state) {
        return;
    }

    ESP_LOGI(TAG,
             "Runtime synchronization: %s -> %s (%s)",
             runtime_sync_state_name(runtime_sync_state),
             runtime_sync_state_name(next_state),
             reason != NULL ? reason : "unspecified");

    runtime_sync_state = next_state;
}

/*
 * Ordinary application traffic is permitted only while
 * authenticated operational synchronization is established.
 */
static bool runtime_application_sync_ready(void)
{
    return runtime_sync_state == IV_G_SYNC_SYNCED &&
           iv_a_session_keys_ready &&
           iv_a_bootstrap_ready &&
           iv_a_operational_state_ready &&
           iv_a_operational_state.initialized &&
           iv_a_recovery_state_ready &&
           !iv_a_recovery_state.recovery_in_progress &&
           iv_a_recovery_state.current_epoch ==
               iv_a_operational_state.epoch;
}

/*
 * Authenticated runtime observation refresh response.
 *
 * This is not a runtime profile, recovery command,
 * or cryptographic epoch transition.
 */
#define IV_G_REFRESH_REQUIRED_BODY "status=REFRESH_REQUIRED"
#define IV_G_MAX_CONSECUTIVE_REFRESHES 3U
#define IV_G_MAX_INTERVAL_BOUNDARY_REFRESHES 20U

static int apply_config(
    const char *body,
    int64_t observation_time_us,
    bool is_control_report,
    bool initial_control_exchange,
    bool initial_configuration_completed,
    uint64_t *last_applied_interval_id,
    uint64_t *last_valid_profile_interval_id,
    int64_t *configuration_deadline_us,
    int64_t *key_update_deadline_us)
{
    if (last_applied_interval_id == NULL ||
        last_valid_profile_interval_id == NULL ||
        configuration_deadline_us == NULL ||
        key_update_deadline_us == NULL ||
        observation_time_us < 0 ||
        !iv_a_recovery_state_ready ||
        iv_a_recovery_state.control_interval_id == 0U ||
        iv_a_recovery_state.recovery_in_progress ||
        iv_a_recovery_state.replay_authorized ||
        iv_a_recovery_state.partial_rekey_authorized) {
        return -1;
    }
    iv_a_runtime_config_t config = {0};

    if (iv_a_runtime_config_parse(body, &config) != 0) {
        ESP_LOGE(TAG, "Invalid runtime configuration rejected");
        return -1;
    }

    /*
     * Runtime configuration and recovery authorization use
     * the same authoritative controller interval namespace.
     *
     * Neither authenticated interval reference may be
     * bypassed by an older runtime configuration.
     *
     * Configuration application must not reset or replenish
     * recovery or partial-rekey allowances.
     */
    if (config.control_interval_id <
            *last_applied_interval_id ||
        config.control_interval_id <
            iv_a_recovery_state.control_interval_id) {

        ESP_LOGE(
            TAG,
            "Backward controller interval rejected: "
            "configuration=%" PRIu64
            ", previous_configuration=%" PRIu64
            ", recovery_interval=%" PRIu64,
            config.control_interval_id,
            *last_applied_interval_id,
            iv_a_recovery_state.control_interval_id
        );

        return -1;
    }
    /*
     * IV-G: independently enforce the transaction context
     * associated with the authenticated configuration.
     */

    if (initial_control_exchange &&
        !is_control_report) {

        ESP_LOGE(TAG,
                 "Invalid initial CONTROL transaction context");

        return -1;
    }

    if (config.rekey &&
        (!is_control_report ||
         initial_control_exchange ||
         !initial_configuration_completed)) {

        ESP_LOGE(TAG,
                 "Forward key evolution requires subsequent "
                 "authenticated CONTROL coordination");

        return -1;
    }

    /*
     * APPLICATION responses cannot establish a runtime
     * profile or introduce a new controller interval.
     */

    if (!is_control_report &&
        (!initial_configuration_completed ||
         *last_valid_profile_interval_id == 0U ||
         config.control_interval_id !=
             *last_valid_profile_interval_id ||
         config.control_interval_id !=
             *last_applied_interval_id)) {

        ESP_LOGE(TAG,
                 "APPLICATION response cannot establish "
                 "a new controller profile");

        return -1;
    }

    /*
     * A controller profile is immutable within its
     * authoritative control interval.
     *
     * Timing metadata and authorized epoch transitions
     * are evaluated separately.
     */

    if (*last_valid_profile_interval_id != 0U &&
        config.control_interval_id ==
            *last_valid_profile_interval_id) {

        if (strcmp(config.mode, operating_mode) != 0 ||
            config.whitening_probability !=
                whitening_probability ||
            config.key_update_interval_s !=
                key_update_interval_s ||
            config.tx_limit_pps != tx_limit_pps ||
            config.recovery_depth != recovery_depth) {

            ESP_LOGE(TAG,
                     "Conflicting runtime profile within "
                     "the same controller interval");

            return -1;
        }
    }

    /*
     * Reject inconsistent local timing before performing
     * any operational-key state transition.
     */

    const int64_t authorization_time_us =
        esp_timer_get_time();

    if (authorization_time_us < observation_time_us) {
        return -1;
    }

    const int64_t validity_us =
        (int64_t)config.valid_for_ms * 1000LL;
    if (observation_time_us >
        INT64_MAX - validity_us) {
        return -1;
    }
    const bool repeated_valid_profile =
        initial_configuration_completed &&
        !initial_control_exchange &&
        *last_valid_profile_interval_id != 0U &&
        config.control_interval_id ==
            *last_valid_profile_interval_id;

    int64_t candidate_deadline_us =
        observation_time_us + validity_us;

    /*
     * Repeated configurations within the same controller
     * interval cannot extend an established local
     * configuration validity deadline.
     */

    if (repeated_valid_profile &&
        *configuration_deadline_us > 0 &&
        candidate_deadline_us >
            *configuration_deadline_us) {

        candidate_deadline_us =
            *configuration_deadline_us;
    }

    /*
     * IV-G: authenticated operational-key lifetime.
     *
     * Use the original observation timestamp rather
     * than response reception time. Communication
     * and processing delays must not artificially
     * extend the controller-authorized key lifetime.
     */
    if (
        config.key_update_interval_s != 10 &&
        config.key_update_interval_s != 20 &&
        config.key_update_interval_s != 40
    ) {
        return -1;
    }

    const uint32_t maximum_key_lifetime_ms =
        (uint32_t)config.key_update_interval_s * 1000U;

    if (
        config.key_remaining_ms >
            maximum_key_lifetime_ms ||
        (config.rekey &&
         config.key_remaining_ms !=
             maximum_key_lifetime_ms)
    ) {
        ESP_LOGE(
            TAG,
            "Invalid authenticated operational-key lifetime"
        );

        return -1;
    }

    const int64_t key_remaining_us =
        (int64_t)config.key_remaining_ms * 1000LL;

    if (
        observation_time_us >
            INT64_MAX - key_remaining_us
    ) {
        return -1;
    }

    int64_t candidate_key_deadline_us =
        observation_time_us + key_remaining_us;

    /*
     * Repeated ordinary configurations under the same
     * immutable controller profile must not extend the
     * local lifetime estimate of the current key.
     *
     * A committed forward transition establishes a
     * replacement key lifetime.
     *
     * Initial coordination after recovery establishes
     * the authenticated schedule for the recovered key.
     */

    if (repeated_valid_profile &&
        !config.rekey &&
        *key_update_deadline_us > 0 &&
        candidate_key_deadline_us >
            *key_update_deadline_us) {

        candidate_key_deadline_us =
            *key_update_deadline_us;
    }

    if (config.rekey) {
        if (!iv_a_operational_state_ready ||
            iv_a_operational_state.epoch >=
                UINT64_MAX - 1U ||
            config.next_epoch != iv_a_operational_state.epoch + 1U) {
            ESP_LOGE(TAG, "Rejected invalid or out-of-order IV-D rekey command");
            return -1;
        }

        /*
         * IV-G: capture the execution boundary of the actual
         * forward key-generation operation.
         *
         * These timestamps describe elapsed execution time,
         * not an individual INA219 energy measurement.
         *
         * Continuous energy integration remains authoritative.
         */
        const uint64_t key_update_previous_epoch =
            iv_a_operational_state.epoch;

        /*
         * Count actual execution attempts, rather than
         * merely receiving an authenticated rekey command.
         */
        if (iv_g_key_update_attempt_count == UINT64_MAX) {
            ESP_LOGE(
                TAG,
                "Forward key-update accounting counter exhausted"
            );

            return -1;
        }

        const uint64_t key_update_attempt_id =
            ++iv_g_key_update_attempt_count;

        /*
         * IV-G(c): Measure the complete forward key update.
         *
         * The same timing boundaries are reused by the
         * operation-level and epoch-specific telemetry.
         *
         * Continuous device-energy integration remains
         * authoritative for residual-energy accounting.
         */
        iv_g_operation_measurement_t key_measurement = {0};

        iv_g_key_component_measurement_t
            key_components = {0};

        iv_g_cycle_stamp_t key_cycle_stamp = {0};

        iv_g_cycle_result_t key_update_cycles =
            iv_g_cycle_result_unexecuted();

        iv_g_operation_measurement_begin(
            &key_measurement
        );

        /*
         * Start the complete processor-counter observation
         * after the operation energy snapshot has been read.
         */
        iv_g_cycle_begin(&key_cycle_stamp);

        const int key_update_result =
            iv_a_operational_state_advance_measured(
                &iv_a_operational_state,
                iv_a_session_binding_token,
                CONFIG_DEVICE_ID,
                config.whitening_probability,
                &key_components);

        /*
         * Capture the processor counter before energy
         * snapshot collection and deferred telemetry submission.
         */
        key_update_cycles =
            iv_g_cycle_end(&key_cycle_stamp);

        iv_g_operation_observation_t
            key_operation_observation = {0};

        /*
         * Capture the completed execution and energy
         * observation without synchronous publication.
         *
         * Observation failure does not change the
         * cryptographic execution result.
         */
        (void)iv_g_operation_measurement_capture(
            &key_measurement,
            &key_operation_observation
        );

        /*
         * A successful local commitment requires both
         * successful execution and the requested epoch.
         *
         * This does not establish mutual device-server
         * synchronization or durable remote commitment.
         */
        const bool key_update_committed =
            key_update_result == 0 &&
            iv_a_operational_state.initialized &&
            iv_a_operational_state.epoch == config.next_epoch;

        if (key_update_committed) {

            ++iv_g_key_update_commit_count;

        } else {

            ++iv_g_key_update_failure_count;
        }

        /*
         * IV-G(c): Account for actual executed AES and KDF
         * operations independently of local epoch commitment.
         *
         * Failed operations retain their valid counter
         * observations. Unexecuted operations contribute zero.
         */

        const iv_g_cycle_result_t *const aes_components[] = {
            &key_components.whitening.aes_key_setup_cycles,
            &key_components.whitening.aes_ctr_cycles
        };

        const iv_g_cycle_result_t *const kdf_components[] = {
            &key_components.temporary_kdf_cycles,
            &key_components.session_kdf_cycles,
            &key_components.operational_kdf_cycles
        };

        const iv_g_executed_cycle_accounting_t
            aes_accounting =
                iv_g_account_executed_cycles(
                    aes_components,
                    sizeof(aes_components) /
                    sizeof(aes_components[0])
                );

        const iv_g_executed_cycle_accounting_t
            kdf_accounting =
                iv_g_account_executed_cycles(
                    kdf_components,
                    sizeof(kdf_components) /
                    sizeof(kdf_components[0])
                );

        /*
         * Computational observation validity is separate
         * from successful cryptographic completion.
         */
        const bool aes_sequence_completed =
            key_components.whitening.aes_selected == 1 &&
            key_components.whitening.aes_success == 1 &&
            aes_accounting.executed_components == 2U;

        const bool kdf_sequence_completed =
            key_update_committed &&
            kdf_accounting.executed_components == 3U;

        /*
         * A failed candidate operation can still consume
         * energy. Its whitening outcome must not be inferred
         * from the previously committed operational state.
         */
        const int key_update_whitening_decision =
            key_update_committed
                ? (int)iv_a_operational_state.whitening_applied
                : -1;

        /*
         * Candidate selection can be observed even when
         * subsequent cryptographic operations fail.
         */
        const int key_update_candidate_whitening_selected =
            key_components.whitening.aes_selected;

        const int key_update_candidate_whitening_applied =
            key_components.whitening_decision;

        /*
         * Consolidate all observations before the existing
         * success/failure branches.
         *
         * Both successful and failed attempts are submitted.
         * No secret cryptographic state is copied.
         */
        iv_g_key_update_telemetry_t telemetry_record = {
            .boot_counter = boot_counter,

            .attempt_id = key_update_attempt_id,

            .previous_epoch = key_update_previous_epoch,

            .requested_epoch = config.next_epoch,

            .resulting_epoch = iv_a_operational_state.epoch,

            .control_interval_id =
                config.control_interval_id,

            .whitening_probability =
                config.whitening_probability,

            .operation_result = key_update_result,

            .local_epoch_committed =
                key_update_committed,

            .committed_whitening_decision =
                key_update_whitening_decision,

            .candidate_whitening_selected =
                key_update_candidate_whitening_selected,

            .candidate_whitening_applied =
                key_update_candidate_whitening_applied,

            .attempt_count =
                iv_g_key_update_attempt_count,

            .commit_count =
                iv_g_key_update_commit_count,

            .failure_count =
                iv_g_key_update_failure_count,

            .operation =
                key_operation_observation,

            .components =
                key_components,

            .total_cycles =
                key_update_cycles,

            .aes_accounting =
                aes_accounting,

            .kdf_accounting =
                kdf_accounting,

            .aes_sequence_completed =
                aes_sequence_completed,

            .kdf_sequence_completed =
                kdf_sequence_completed
        };

        /*
         * Zero-wait submission.
         *
         * Queue exhaustion or telemetry unavailability
         * must not modify the cryptographic result.
         */
        (void)iv_g_key_telemetry_submit(
            &telemetry_record
        );

        if (key_update_result != 0) {
            ESP_LOGE(TAG, "IV-D forward-only epoch transition failed");
            return -1;
        }

        if (iv_a_operational_state.epoch != config.next_epoch) {
            ESP_LOGE(TAG, "IV-D epoch transition produced an unexpected epoch");
            return -1;
        }

        /*
         * The authenticated forward-only transition succeeded.
         * Keep local recovery bookkeeping aligned with the
         * newly committed operational epoch.
         */
        if (!iv_a_recovery_state_ready ||
            iv_a_recovery_state.recovery_in_progress) {
            ESP_LOGE(TAG,
                     "Recovery bookkeeping unavailable after epoch transition");

            set_runtime_sync_state(
                IV_G_SYNC_UNSYNC,
                "inconsistent recovery bookkeeping");

            return -1;
        }

        iv_a_recovery_state.current_epoch =
            iv_a_operational_state.epoch;

        iv_a_recovery_state.target_epoch =
            iv_a_operational_state.epoch;

        /*
         * Record the actual whitening outcome associated with
         * this committed forward transition, rather than
         * inferring it from the configured probability.
         */
        ESP_LOGI(
            TAG,
            "IV_D_EPOCH_ADVANCED: "
            "previous_epoch=%llu, "
            "next_epoch=%llu, "
            "whitening_probability=%.1f, "
            "whitening_applied=%u, "
            "whitening_decision=%u, "
            "control_interval_id=%llu, "
            "key_transition_committed=1",
            (unsigned long long)(config.next_epoch - 1U),
            (unsigned long long)iv_a_operational_state.epoch,
            (double)config.whitening_probability,
            (unsigned int)
                iv_a_operational_state.whitening_applied,
            (unsigned int)
                iv_a_operational_state.whitening_applied,
            (unsigned long long)config.control_interval_id
        );
    }

    const int64_t now_us = esp_timer_get_time();
    if (now_us < observation_time_us) {
        return -1;
    }
    *last_applied_interval_id =
        config.control_interval_id;
    *configuration_deadline_us =
        candidate_deadline_us;

    /*
     * An authenticated forward transition has already
     * committed the replacement operational key.
     *
     * Publish its deadline even if the accompanying
     * runtime profile has expired during transport.
     */
    if (config.rekey) {

        *key_update_deadline_us =
            candidate_key_deadline_us;
    }

    if (config.valid_for_ms == 0U ||
        now_us >= candidate_deadline_us) {

        /*
         * An expired ordinary configuration cannot
         * extend the existing operational-key deadline.
         *
         * A more conservative deadline may be retained.
         */
        if (
            !config.rekey &&
            *key_update_deadline_us > 0 &&
            candidate_key_deadline_us <
                *key_update_deadline_us
        ) {
            *key_update_deadline_us =
                candidate_key_deadline_us;
        }

        ESP_LOGW(TAG,
                 "Authenticated runtime configuration expired; "
                 "application admission remains disabled");
        return 1;
    }
    /*
     * A valid authenticated runtime profile supplies
     * the controller-authoritative remaining lifetime
     * of the currently committed operational key.
     *
     * This updates the local deadline estimate.
     * It does not independently restart the server's
     * key-lifetime timer.
     */
    *key_update_deadline_us =
        candidate_key_deadline_us;

    strlcpy(operating_mode, config.mode, sizeof(operating_mode));
    whitening_probability = config.whitening_probability;
    key_update_interval_s = config.key_update_interval_s;
    tx_limit_pps = config.tx_limit_pps;
    recovery_depth = config.recovery_depth;

    /*
     * Only a successfully established valid profile
     * advances this separate profile interval marker.
     */

    *last_valid_profile_interval_id =
        config.control_interval_id;

    /*
     * IV-G experimental observation of a successfully
     * applied authenticated runtime profile.
     *
     * Profile application is distinct from subsequent
     * application admission and packet delivery.
     */
    ESP_LOGI(
        TAG,
        "IV_G_CONFIG_APPLIED: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "energy_run_id=%" PRIu64 ", "
        "control_interval_id=%" PRIu64 ", "
        "epoch=%" PRIu64 ", "
        "applied_at_us=%" PRId64 ", "
        "observation_time_us=%" PRId64 ", "
        "configuration_deadline_us=%" PRId64 ", "
        "key_update_deadline_us=%" PRId64 ", "
        "mode=%s, "
        "whitening_probability=%.1f, "
        "key_update_interval_s=%d, "
        "tx_limit_pps=%d, "
        "recovery_depth=%d, "
        "key_remaining_ms=%" PRIu32 ", "
        "is_control_report=%u, "
        "initial_control_exchange=%u, "
        "repeated_profile=%u, "
        "rekey=%u, "
        "profile_applied=1",
        CONFIG_DEVICE_ID,
        boot_counter,
        energy_run_id,
        config.control_interval_id,
        iv_a_operational_state.epoch,
        now_us,
        observation_time_us,
        *configuration_deadline_us,
        *key_update_deadline_us,
        operating_mode,
        (double)whitening_probability,
        key_update_interval_s,
        tx_limit_pps,
        recovery_depth,
        config.key_remaining_ms,
        is_control_report ? 1U : 0U,
        initial_control_exchange ? 1U : 0U,
        repeated_valid_profile ? 1U : 0U,
        config.rekey ? 1U : 0U
    );

    ESP_LOGI(TAG, "Applied config: mode=%s p=%.1f key_interval=%d "
             "tx_limit=%d recovery_depth=%d",
             operating_mode, whitening_probability,
             key_update_interval_s, tx_limit_pps, recovery_depth);

    ESP_LOGI(
        TAG,
        "Authenticated key schedule: epoch=%" PRIu64
        ", interval=%d s"
        ", remaining=%" PRIu32 " ms"
        ", deadline=%" PRId64 " us"
        ", due=%d",
        iv_a_operational_state.epoch,
        key_update_interval_s,
        config.key_remaining_ms,
        *key_update_deadline_us,
        now_us >= *key_update_deadline_us ? 1 : 0
    );

    return 0;
}

static void wifi_event_handler(void *arg, esp_event_base_t base,
                               int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(wifi_events, WIFI_CONNECTED_BIT);
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        xEventGroupSetBits(wifi_events, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init_sta(void)
{
    wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                wifi_event_handler, NULL));

    wifi_config_t wifi_config = {0};
    strlcpy((char *)wifi_config.sta.ssid, CONFIG_WIFI_SSID,
            sizeof(wifi_config.sta.ssid));
    strlcpy((char *)wifi_config.sta.password, CONFIG_WIFI_PASSWORD,
            sizeof(wifi_config.sta.password));
    wifi_config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    xEventGroupWaitBits(wifi_events, WIFI_CONNECTED_BIT, pdFALSE,
                        pdTRUE, portMAX_DELAY);
    ESP_LOGI(TAG, "Wi-Fi connected");
}


#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)


static int iv_g_udp_decode_application_response(
    const uint8_t *wire,
    size_t wire_length,
    uint8_t *ack,
    size_t ack_capacity,
    size_t *ack_length,
    uint8_t *config,
    size_t config_capacity,
    size_t *config_length)
{
    if (ack_length != NULL) {
        *ack_length = 0U;
    }

    if (config_length != NULL) {
        *config_length = 0U;
    }

    if (wire == NULL ||
        ack == NULL ||
        ack_length == NULL ||
        config == NULL ||
        config_length == NULL ||
        ack_capacity < IV_A_ACK_MAX_SIZE ||
        wire_length <
            IV_G_UDP_PREFIX_SIZE + IV_A_ACK_MAX_SIZE ||
        wire_length > IV_G_UDP_DATAGRAM_MAX_SIZE) {
        return -1;
    }

    const size_t ack_wire_length =
        IV_G_UDP_PREFIX_SIZE + IV_A_ACK_MAX_SIZE;

    const uint32_t declared_ack_length =
        ((uint32_t)wire[0] << 24) |
        ((uint32_t)wire[1] << 16) |
        ((uint32_t)wire[2] << 8) |
        (uint32_t)wire[3];

    if (declared_ack_length != IV_A_ACK_MAX_SIZE) {
        return -1;
    }

    size_t decoded_ack_length = 0U;
    size_t decoded_config_length = 0U;

    if (iv_g_udp_decode_binary_frame(
            wire,
            ack_wire_length,
            ack,
            ack_capacity,
            &decoded_ack_length
        ) != 0) {
        return -1;
    }

    const size_t remaining =
        wire_length - ack_wire_length;

    if (remaining != 0U) {

        if (iv_g_udp_decode_binary_frame(
                wire + ack_wire_length,
                remaining,
                config,
                config_capacity,
                &decoded_config_length
            ) != 0) {
            return -1;
        }

        if (decoded_config_length <=
                IV_A_PACKET_HEADER_SIZE + 16U) {
            return -1;
        }
    }

    *ack_length = decoded_ack_length;
    *config_length = decoded_config_length;

    return 0;
}



static int iv_g_udp_receive_authenticated_response(
    int fd,
    const iv_a_data_plane_t *plane,
    int64_t deadline_us,
    uint8_t *ack,
    size_t ack_capacity,
    size_t *ack_length,
    uint8_t *response,
    size_t response_capacity,
    size_t *response_length,
    uint8_t *config_plaintext,
    size_t config_capacity,
    size_t *config_length,
    uint8_t *authenticated_status)
{
    if (fd < 0 ||
        plane == NULL ||
        !plane->initialized ||
        !plane->awaiting_ack ||
        plane->operational_state == NULL ||
        !plane->operational_state->initialized ||
        ack == NULL ||
        ack_length == NULL ||
        response == NULL ||
        response_length == NULL ||
        config_plaintext == NULL ||
        config_capacity < 2U ||
        config_length == NULL ||
        authenticated_status == NULL ||
        deadline_us <= 0) {
        return -1;
    }

    uint8_t wire[IV_G_UDP_DATAGRAM_MAX_SIZE];

    *ack_length = 0U;
    *response_length = 0U;
    *config_length = 0U;

    *authenticated_status = IV_A_ACK_STATUS_REJECTED;

    for (;;) {

        const int64_t now_us = esp_timer_get_time();

        if (now_us >= deadline_us) {
            return 1;
        }

        const int64_t remaining_us =
            deadline_us - now_us;

        struct timeval timeout = {
            .tv_sec = remaining_us / 1000000LL,
            .tv_usec = remaining_us % 1000000LL
        };

        fd_set read_set;

        FD_ZERO(&read_set);
        FD_SET(fd, &read_set);

        int ready = select(
            fd + 1,
            &read_set,
            NULL,
            NULL,
            &timeout
        );

        if (ready < 0 && errno == EINTR) {
            continue;
        }

        if (ready < 0) {
            return -1;
        }

        if (ready == 0) {
            return 1;
        }

        size_t wire_length = 0U;

        int receive_result =
            iv_g_udp_receive_datagram(
                fd,
                wire,
                sizeof(wire),
                &wire_length,
                MSG_DONTWAIT
            );

        if (receive_result != 0) {
            continue;
        }

        size_t candidate_ack_length = 0U;
        size_t candidate_response_length = 0U;
        size_t candidate_config_length = 0U;

        uint8_t candidate_status =
            IV_A_ACK_STATUS_REJECTED;

        if (iv_g_udp_decode_application_response(
                wire,
                wire_length,
                ack,
                ack_capacity,
                &candidate_ack_length,
                response,
                response_capacity,
                &candidate_response_length
            ) != 0) {
            continue;
        }

        /*
         * Authenticate without clearing the pending
         * retransmission transaction.
         */

        if (iv_a_ack_verify(
                plane->operational_state->epoch_keys.k_ack_aead,
                plane->operational_state->epoch_keys.k_ack_nonce,
                &plane->pending_context,
                ack,
                candidate_ack_length,
                &candidate_status
            ) != 0) {
            continue;
        }

        if (candidate_status == IV_A_ACK_STATUS_OK) {

            if (candidate_response_length == 0U) {
                continue;
            }

            iv_a_packet_context_t config_context =
                plane->pending_context;

            config_context.direction = 1U;

            if (iv_a_secure_packet_decrypt(
                    plane->operational_state->epoch_keys.k_aead,
                    plane->operational_state->epoch_keys.k_enc_nonce,
                    &config_context,
                    response,
                    candidate_response_length,
                    config_plaintext,
                    config_capacity - 1U,
                    &candidate_config_length
                ) != 0) {
                continue;
            }

            if (candidate_config_length == 0U ||
                candidate_config_length >
                    IV_A_RUNTIME_CONFIG_MAX_BODY_LEN ||
                memchr(
                    config_plaintext,
                    '\0',
                    candidate_config_length
                ) != NULL) {
                continue;
            }

            config_plaintext[
                candidate_config_length
            ] = '\0';

        } else {

            if (candidate_response_length != 0U) {
                continue;
            }

            if (candidate_status !=
                    IV_A_ACK_STATUS_KEY_EXPIRED &&
                candidate_status !=
                    IV_A_ACK_STATUS_CONFIG_EXPIRED &&
                candidate_status !=
                    IV_A_ACK_STATUS_REJECTED &&
                candidate_status !=
                    IV_A_ACK_STATUS_RETRY) {
                continue;
            }
        }

        if (esp_timer_get_time() >= deadline_us) {
            return 1;
        }

        *ack_length = candidate_ack_length;

        *response_length =
            candidate_response_length;

        *config_length =
            candidate_config_length;

        *authenticated_status =
            candidate_status;

        return 0;
    }
}


static int iv_g_connect_experimental_udp(void)
{
    struct sockaddr_in dest = {0};

    dest.sin_family = AF_INET;
    dest.sin_port = htons(
        CONFIG_IV_G_EXPERIMENTAL_UDP_PORT
    );

    if (inet_pton(
            AF_INET,
            CONFIG_SERVER_IP,
            &dest.sin_addr
        ) != 1) {
        return -1;
    }

    int fd = socket(
        AF_INET,
        SOCK_DGRAM,
        IPPROTO_UDP
    );

    if (fd < 0) {
        return -1;
    }

    struct timeval timeout = {
        .tv_sec = 10,
        .tv_usec = 0
    };

    if (setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            sizeof(timeout)
        ) != 0 ||
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &timeout,
            sizeof(timeout)
        ) != 0) {

        close(fd);
        return -1;
    }

    if (connect(
            fd,
            (struct sockaddr *)&dest,
            sizeof(dest)
        ) != 0) {

        close(fd);
        return -1;
    }

    ESP_LOGI(
        TAG,
        "Experimental UDP peer configured: %s:%d",
        CONFIG_SERVER_IP,
        CONFIG_IV_G_EXPERIMENTAL_UDP_PORT
    );

    return fd;
}


static int iv_g_udp_send_application_frame(
    int fd,
    const uint8_t *frame,
    size_t frame_length)
{
    uint8_t wire[
        IV_G_UDP_BINARY_MAX_SIZE
    ];

    size_t wire_length = 0U;

    if (iv_g_udp_encode_binary_frame(
            frame,
            frame_length,
            wire,
            sizeof(wire),
            &wire_length
        ) != 0) {
        return -1;
    }

    return iv_g_udp_send_datagram(
        fd,
        wire,
        wire_length,
        0
    );
}

#endif


static int connect_to_server(void)
{
    struct sockaddr_in dest = {0};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(CONFIG_SERVER_PORT);
    if (inet_pton(AF_INET, CONFIG_SERVER_IP, &dest.sin_addr) != 1)
        return -1;

    sock_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (sock_fd < 0) return -1;

    struct timeval timeout = {
        .tv_sec = 10,
        .tv_usec = 0
    };

    if (setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) != 0 ||
        setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO,
                   &timeout, sizeof(timeout)) != 0) {
        ESP_LOGE(TAG, "Could not configure TCP socket timeouts");
        close(sock_fd);
        sock_fd = -1;
        return -1;
    }

    if (connect(sock_fd, (struct sockaddr *)&dest, sizeof(dest)) != 0) {
        close(sock_fd);
        sock_fd = -1;
        return -1;
    }
    ESP_LOGI(TAG, "Connected to desktop %s:%d",
             CONFIG_SERVER_IP, CONFIG_SERVER_PORT);
    return 0;
}

static int receive_all(uint8_t *buffer, size_t length)
{
    size_t offset = 0U;

    if (buffer == NULL || length == 0U || sock_fd < 0) {
        return -1;
    }

    while (offset < length) {
        int received = recv(sock_fd, buffer + offset, length - offset, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return -1;
        }
        offset += (size_t)received;
    }

    return 0;
}

static int send_binary_frame(const uint8_t *frame, size_t frame_len)
{
    uint8_t prefix[4];

    if (frame == NULL || frame_len == 0U ||
        frame_len > IV_A_IVRP_ENVELOPE_MAX_SIZE) {
        return -1;
    }

    prefix[0] = (uint8_t)(frame_len >> 24);
    prefix[1] = (uint8_t)(frame_len >> 16);
    prefix[2] = (uint8_t)(frame_len >> 8);
    prefix[3] = (uint8_t)frame_len;

    if (send_all((const char *)prefix, sizeof(prefix)) != 0 ||
        send_all((const char *)frame, frame_len) != 0) {
        return -1;
    }

    return 0;
}

static int receive_binary_frame(uint8_t *frame, size_t capacity,
                                size_t *frame_len)
{
    uint8_t prefix[4];
    uint32_t length;

    if (frame == NULL || frame_len == NULL || capacity == 0U) {
        return -1;
    }

    *frame_len = 0U;

    if (receive_all(prefix, sizeof(prefix)) != 0) {
        return -1;
    }

    length = ((uint32_t)prefix[0] << 24) |
             ((uint32_t)prefix[1] << 16) |
             ((uint32_t)prefix[2] << 8) |
             (uint32_t)prefix[3];

    if (length == 0U || length > capacity ||
        length > IV_A_IVRP_ENVELOPE_MAX_SIZE) {
        ESP_LOGE(TAG, "Invalid binary frame length: %lu",
                 (unsigned long)length);
        return -1;
    }

    if (receive_all(frame, (size_t)length) != 0) {
        return -1;
    }

    *frame_len = (size_t)length;
    return 0;
}

/*
 * Return values:
 *   0  complete frame received
 *   1  receive timeout before consuming any byte of the frame prefix
 *  -1  connection error, malformed frame, or partial-frame timeout
 *
 * Retrying is safe only for return value 1. Once any prefix/body byte
 * has been consumed, the caller must close the TCP connection.
 */

/*
 * IV-D authenticated synchronization client.
 *
 * Called by the active authenticated recovery procedure after IV-A
 * session establishment. It authenticates the server's epoch and
 * per-epoch whitening history, retains the exact IVSR request context,
 * and leaves operational-state modification to the recovery procedure.
 */
/*
 * Existing absolute-deadline transport helpers.
 * Implementations are defined later in this file.
 */
static int64_t iv_g_remaining_deadline_us(
    int64_t deadline_us
);

static int iv_g_send_binary_frame_until(
    const uint8_t *frame,
    size_t frame_len,
    int64_t deadline_us
);

static void iv_g_abort_control_stream(void);


/*
 * Synchronization authorization must follow the fresh
 * authenticated recovery observation without resetting
 * its absolute transmission deadline.
 */
static int perform_iv_a_sync_exchange(
    iv_a_sync_response_t *verified_response,
    iv_a_sync_request_context_t *verified_context,
    int64_t observation_deadline_us,
    uint64_t observed_server_epoch,
    const uint8_t observation_nonce[IV_G_RO_NONCE_SIZE])
{
    iv_a_sync_request_context_t context;
    uint8_t request_wire[IV_A_SYNC_REQUEST_MAX_SIZE];
    uint8_t response_wire[IV_A_SYNC_RESPONSE_MAX_SIZE];
    size_t request_length = 0U;
    size_t response_length = 0U;
    size_t device_id_length;
    int result = -1;

    memset(&context, 0, sizeof(context));
    memset(request_wire, 0, sizeof(request_wire));
    memset(response_wire, 0, sizeof(response_wire));

    if (verified_response == NULL ||
        verified_context == NULL ||
        !iv_a_session_keys_ready ||
        !iv_a_operational_state_ready ||
        sock_fd < 0) {
        ESP_LOGE(TAG, "Synchronization prerequisites are unavailable");
        goto cleanup;
    }

    memset(verified_response, 0, sizeof(*verified_response));
    memset(verified_context, 0, sizeof(*verified_context));

    if (
        observation_nonce == NULL ||
        observed_server_epoch == UINT64_MAX ||
        observed_server_epoch <
            iv_a_operational_state.epoch ||
        iv_g_remaining_deadline_us(
            observation_deadline_us) <= 0
    ) {
        ESP_LOGE(
            TAG,
            "Invalid or expired recovery observation context"
        );

        goto cleanup;
    }

    device_id_length = strlen(CONFIG_DEVICE_ID);

    if (device_id_length == 0U ||
        device_id_length > IV_A_SYNC_DEVICE_ID_MAX ||
        IV_G_RECOVERY_CAPABILITY == 0U ||
        IV_G_RECOVERY_CAPABILITY > IV_A_SYNC_MAX_DEPTH) {
        ESP_LOGE(TAG, "Invalid synchronization request parameters");
        goto cleanup;
    }

    memcpy(context.device_id, CONFIG_DEVICE_ID, device_id_length);
    context.device_id_len = (uint8_t)device_id_length;
    memcpy(context.t_sess, iv_a_session_binding_token,
           sizeof(context.t_sess));
    context.current_epoch = iv_a_operational_state.epoch;
    /*
     * Advertise capability rather than a potentially
     * expired runtime recovery profile.
     *
     * The authenticated IVSS response determines the
     * actual controller-authorized replay work.
     */
    context.maximum_depth =
        (uint32_t)IV_G_RECOVERY_CAPABILITY;

    /*
     * Bind IVSR to the exact authenticated IVRQ/IVRO
     * transaction.
     *
     * Separate protocol authentication domains remain
     * unchanged.
     */
    if (sizeof(context.nonce) != IV_G_RO_NONCE_SIZE) {
        ESP_LOGE(TAG, "Recovery nonce size mismatch");
        goto cleanup;
    }

    memcpy(
        context.nonce,
        observation_nonce,
        sizeof(context.nonce)
    );

    if (iv_a_sync_request_encode(
            iv_a_operational_state.secrets.k_sync,
            &context,
            request_wire,
            sizeof(request_wire),
            &request_length) != 0 ||
        request_length == 0U) {
        ESP_LOGE(TAG, "Could not encode authenticated sync request");
        goto cleanup;
    }

    if (iv_g_send_binary_frame_until(
            request_wire,
            request_length,
            observation_deadline_us) != 0) {

        ESP_LOGE(
            TAG,
            "Synchronization request transmission failed "
            "or recovery observation deadline expired"
        );

        goto cleanup;
    }

    /*
     * Local transmission completion is not server
     * admission. The server independently verifies
     * freshness before authorizing recovery work.
     */

    if (receive_binary_frame(
            response_wire,
            sizeof(response_wire),
            &response_length) != 0) {
        ESP_LOGE(TAG, "Could not receive synchronization response");
        goto cleanup;
    }

    if (iv_a_sync_response_verify(
            iv_a_operational_state.secrets.k_sync,
            &context,
            response_wire,
            response_length,
            verified_response) != 0) {
        ESP_LOGE(TAG, "Synchronization response authentication failed");
        memset(verified_response, 0, sizeof(*verified_response));
        goto cleanup;
    }

    /*
     * Both IVRS and IVSS are authenticated independently.
     * They must describe the same server epoch for this
     * recovery observation transaction.
     */
    if (
        verified_response->target_epoch !=
            observed_server_epoch ||
        context.current_epoch !=
            iv_a_operational_state.epoch ||
        memcmp(
            context.t_sess,
            iv_a_session_binding_token,
            sizeof(context.t_sess)
        ) != 0
    ) {
        ESP_LOGE(
            TAG,
            "Authenticated synchronization observation "
            "context mismatch"
        );

        memset(
            verified_response,
            0,
            sizeof(*verified_response)
        );

        goto cleanup;
    }

    *verified_context = context;
    result = 0;
    ESP_LOGI(TAG,
             "Authenticated synchronization response: decision=%u, epoch=%" PRIu64
             ", recovered epochs=%u",
             (unsigned int)verified_response->decision,
             verified_response->target_epoch,
             (unsigned int)verified_response->probability_count);

cleanup:

    if (result != 0) {

        iv_g_abort_control_stream();

        if (verified_response != NULL) {
            mbedtls_platform_zeroize(
                verified_response,
                sizeof(*verified_response)
            );
        }

        if (verified_context != NULL) {
            mbedtls_platform_zeroize(
                verified_context,
                sizeof(*verified_context)
            );
        }
    }

    mbedtls_platform_zeroize(&context, sizeof(context));
    mbedtls_platform_zeroize(request_wire, sizeof(request_wire));
    mbedtls_platform_zeroize(response_wire, sizeof(response_wire));

    return result;
}


/*
 * IV-D authenticated recovery transaction.
 *
 * IVRP probe plaintext:
 *   bytes 0..3  : "IVRP"
 *   byte 4      : protocol version 1
 *   bytes 5..20 : fresh random challenge
 *
 * The server must decrypt this packet and return a normal authenticated
 * ACK bound to the exact packet context before the candidate is committed.
 */

/*
 * Build the independently authenticated IVRP envelope.
 *
 * HMAC input:
 *   domain || identity_length || identity || T_sess || IVSR_nonce
 *   || IVSR_current_epoch || IVSR_maximum_depth
 *   || candidate_epoch || packet_sequence || packet_length
 *   || exact encrypted IVRP packet
 *
 * All integer fields use network byte order.
 */
static int iv_a_build_ivrp_envelope(
    const iv_a_sync_request_context_t *sync_context,
    const char *device_id,
    uint64_t candidate_epoch,
    uint64_t packet_sequence,
    const uint8_t *encrypted_packet,
    size_t encrypted_packet_length,
    uint8_t *envelope,
    size_t envelope_capacity,
    size_t *envelope_length)
{
    static const uint8_t domain[] =
        "IV-A/IVRP-ENVELOPE/V1";
    static const uint8_t magic[4] = {'I', 'V', 'R', 'E'};

    uint8_t authenticated_input[1400] = {0};
    uint8_t tag[32] = {0};
    const mbedtls_md_info_t *md_info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    size_t identity_length;
    size_t auth_offset = 0U;
    size_t total_length;
    size_t envelope_offset;
    uint64_t inner_epoch = 0U;
    uint64_t inner_sequence = 0U;
    int rc = -1;

    if (envelope_length != NULL) {
        *envelope_length = 0U;
    }

    if (sync_context == NULL ||
        device_id == NULL ||
        encrypted_packet == NULL ||
        envelope == NULL ||
        envelope_length == NULL ||
        md_info == NULL) {
        goto cleanup;
    }

    identity_length = strlen(device_id);

    if (identity_length == 0U ||
        identity_length > IV_A_SYNC_DEVICE_ID_MAX ||
        sync_context->device_id_len != identity_length ||
        sync_context->maximum_depth == 0U ||
        sync_context->maximum_depth > IV_A_SYNC_MAX_DEPTH ||
        candidate_epoch <= sync_context->current_epoch ||
        encrypted_packet_length <
            IV_A_PACKET_HEADER_SIZE + IV_A_AEAD_TAG_SIZE ||
        encrypted_packet_length >
            IV_A_PACKET_HEADER_SIZE +
            IV_A_PACKET_MAX_PAYLOAD +
            IV_A_AEAD_TAG_SIZE ||
        encrypted_packet_length > UINT32_MAX) {
        goto cleanup;
    }

    if (memcmp(sync_context->device_id,
               device_id,
               identity_length) != 0) {
        goto cleanup;
    }

    total_length = IV_A_IVRP_ENVELOPE_HEADER_SIZE
                 + encrypted_packet_length
                 + IV_A_IVRP_ENVELOPE_TAG_SIZE;

    if (total_length > envelope_capacity ||
        total_length > IV_A_IVRP_ENVELOPE_MAX_SIZE) {
        goto cleanup;
    }

    /* Ensure the metadata agrees with the encrypted packet header. */
    for (size_t i = 0U; i < 8U; ++i) {
        inner_epoch = (inner_epoch << 8) | encrypted_packet[4U + i];
        inner_sequence =
            (inner_sequence << 8) | encrypted_packet[12U + i];
    }

    if (inner_epoch != candidate_epoch ||
        inner_sequence != packet_sequence) {
        goto cleanup;
    }

    /* Construct the envelope header. */
    memcpy(envelope, magic, sizeof(magic));
    envelope[4] = 1U;

    for (int i = 7; i >= 0; --i) {
        envelope[5U + (size_t)(7 - i)] =
            (uint8_t)(candidate_epoch >> (i * 8));
        envelope[13U + (size_t)(7 - i)] =
            (uint8_t)(packet_sequence >> (i * 8));
    }

    envelope[21] = (uint8_t)(encrypted_packet_length >> 24);
    envelope[22] = (uint8_t)(encrypted_packet_length >> 16);
    envelope[23] = (uint8_t)(encrypted_packet_length >> 8);
    envelope[24] = (uint8_t)encrypted_packet_length;

    memcpy(
        envelope + IV_A_IVRP_ENVELOPE_HEADER_SIZE,
        encrypted_packet,
        encrypted_packet_length
    );

    /*
     * Build the HMAC input in exactly the same order and encoding
     * used by verify_ivrp_envelope() in the desktop server.
     */
    memcpy(
        authenticated_input + auth_offset,
        domain,
        sizeof(domain) - 1U
    );
    auth_offset += sizeof(domain) - 1U;

    authenticated_input[auth_offset++] =
        (uint8_t)identity_length;

    memcpy(
        authenticated_input + auth_offset,
        sync_context->device_id,
        identity_length
    );
    auth_offset += identity_length;

    memcpy(
        authenticated_input + auth_offset,
        sync_context->t_sess,
        sizeof(sync_context->t_sess)
    );
    auth_offset += sizeof(sync_context->t_sess);

    memcpy(
        authenticated_input + auth_offset,
        sync_context->nonce,
        sizeof(sync_context->nonce)
    );
    auth_offset += sizeof(sync_context->nonce);

    for (int i = 7; i >= 0; --i) {
        authenticated_input[auth_offset++] =
            (uint8_t)(sync_context->current_epoch >> (i * 8));
    }

    for (int i = 3; i >= 0; --i) {
        authenticated_input[auth_offset++] =
            (uint8_t)(sync_context->maximum_depth >> (i * 8));
    }

    for (int i = 7; i >= 0; --i) {
        authenticated_input[auth_offset++] =
            (uint8_t)(candidate_epoch >> (i * 8));
    }

    for (int i = 7; i >= 0; --i) {
        authenticated_input[auth_offset++] =
            (uint8_t)(packet_sequence >> (i * 8));
    }

    authenticated_input[auth_offset++] =
        (uint8_t)(encrypted_packet_length >> 24);
    authenticated_input[auth_offset++] =
        (uint8_t)(encrypted_packet_length >> 16);
    authenticated_input[auth_offset++] =
        (uint8_t)(encrypted_packet_length >> 8);
    authenticated_input[auth_offset++] =
        (uint8_t)encrypted_packet_length;

    /*
     * Check the remaining capacity before copying ciphertext.
     * This prevents an out-of-bounds write even if the packet
     * size limits or preceding HMAC fields change in the future.
     */
    if (auth_offset > sizeof(authenticated_input) ||
        encrypted_packet_length >
            sizeof(authenticated_input) - auth_offset) {
        goto cleanup;
    }

    memcpy(
        authenticated_input + auth_offset,
        encrypted_packet,
        encrypted_packet_length
    );
    auth_offset += encrypted_packet_length;

    if (mbedtls_md_hmac(
            md_info,
            iv_a_operational_state.secrets.k_sync,
            sizeof(iv_a_operational_state.secrets.k_sync),
            authenticated_input,
            auth_offset,
            tag) != 0) {
        goto cleanup;
    }

    envelope_offset =
        IV_A_IVRP_ENVELOPE_HEADER_SIZE + encrypted_packet_length;

    memcpy(
        envelope + envelope_offset,
        tag,
        sizeof(tag)
    );

    *envelope_length = total_length;
    rc = 0;

cleanup:
    mbedtls_platform_zeroize(
        authenticated_input,
        sizeof(authenticated_input)
    );
    mbedtls_platform_zeroize(tag, sizeof(tag));

    if (rc != 0 && envelope != NULL && envelope_capacity > 0U) {
        mbedtls_platform_zeroize(envelope, envelope_capacity);
    }

    return rc;
}

typedef struct {
    iv_a_recovery_candidate_context_t candidate;
    iv_a_operational_state_t *active_state;
    const iv_a_sync_request_context_t *sync_context;
    uint8_t authenticated_partial_rekey;
} iv_a_recovery_callback_context_t;


/*
 * IV-G(c): Recovery component measurement workspace.
 *
 * Exclusively owned by the serialized protocol task.
 *
 * Static storage avoids placing large measurement
 * aggregates on the recovery call stack.
 *
 * Invocation-local accounting is reset before each
 * reconciliation. Boot-cumulative accounting survives
 * reconnection, session replacement and partial rekey.
 *
 * No cryptographic key material is retained here.
 */
static iv_g_recovery_epoch_measurement_t
    iv_g_recovery_epoch_workspace = {0};

static iv_g_recovery_component_aggregate_t
    iv_g_recovery_invocation_components = {0};

static iv_g_recovery_component_aggregate_t
    iv_g_recovery_cumulative_components = {0};


/*
 * IV-G(c): Recovery operations outside deterministic
 * epoch reconstruction.
 *
 * These identifiers distinguish local cryptographic
 * computation from network-dependent operations.
 */
typedef enum {

    IV_G_REC_AUTH_PROBE_ENCRYPTION = 0,

    IV_G_REC_AUTH_ENVELOPE_GENERATION,

    IV_G_REC_AUTH_PROOF_TRANSMISSION,

    IV_G_REC_AUTH_RESPONSE_RECEPTION,

    IV_G_REC_AUTH_FALLBACK_VERIFICATION,

    IV_G_REC_AUTH_ACK_VERIFICATION,

    IV_G_REC_AUTH_CANDIDATE_COMMITMENT,

    IV_G_REC_AUTH_CALLBACK_ROLLBACK,

    IV_G_REC_AUTH_CLEANUP_ROLLBACK,

    IV_G_REC_AUTH_OPERATION_COUNT

} iv_g_recovery_auth_operation_id_t;


/*
 * One operation observation.
 *
 * Execution, timing validity, processor-counter
 * validity and operation outcome are independent.
 *
 * Byte counts describe application-level frame
 * payloads, not physical radio traffic.
 */
typedef struct {

    bool executed;

    bool completed;

    bool timing_valid;

    bool operation_succeeded;

    int operation_result;

    int64_t started_at_us;

    int64_t ended_at_us;

    int64_t duration_us;

    iv_g_cycle_result_t cycles;

    bool byte_count_valid;

    uint64_t observed_bytes;

    /*
     * Authentication success does not necessarily
     * imply protocol-level acceptance.
     */
    bool protocol_acceptance_evaluated;

    bool protocol_accepted;

    /*
     * Non-secret candidate commitment metadata.
     * No cryptographic material is retained.
     */
    bool commitment_state_observed;

    bool commitment_function_invoked;

    uint64_t commitment_target_epoch;

    bool active_epoch_before_valid;

    uint64_t active_epoch_before;

    bool active_epoch_after_valid;

    uint64_t active_epoch_after;

    bool candidate_initialized_before;

    bool candidate_initialized_after;

    bool candidate_commit_postcondition_satisfied;

    /*
     * Rollback observations are independent of
     * candidate commitment observations.
     */
    bool rollback_function_invoked;

    bool rollback_function_returned;

    bool rollback_state_observed;

    bool rollback_context_initialized_before;

    bool rollback_candidate_initialized_before;

    bool rollback_context_initialized_after;

    bool rollback_candidate_initialized_after;

    bool rollback_postcondition_satisfied;

    /*
     * Distinguish deliberately disabled processor
     * measurement from failed processor measurement.
     */
    bool cycle_measurement_expected;

} iv_g_recovery_auth_observation_t;


/*
 * Temporary measurement boundary.
 */
typedef struct {

    int64_t started_at_us;

    iv_g_cycle_stamp_t cycle_stamp;

    bool active;

} iv_g_recovery_auth_stamp_t;


/*
 * Invocation-local authentication observations.
 *
 * Each identified operation is invoked at most once
 * by the current bounded recovery orchestration.
 *
 * Callback rollback and direct cleanup rollback
 * occupy separate observation slots.
 *
 * No cryptographic keys or packet contents are stored.
 */
static iv_g_recovery_auth_observation_t
    iv_g_recovery_auth_observations[
        IV_G_REC_AUTH_OPERATION_COUNT
    ] = {0};


/*
 * Reset authentication observations independently
 * of operational and candidate cryptographic state.
 */
/*
 * IV-G(c): Boot-cumulative recovery operation accounting.
 *
 * All counters describe observed implementation work.
 * These totals are not isolated energy measurements.
 */
typedef struct {

    uint64_t executed_count;
    uint64_t not_executed_count;

    uint64_t completed_count;
    uint64_t incomplete_count;

    uint64_t successful_count;
    uint64_t failed_count;

    uint64_t valid_duration_count;
    uint64_t invalid_duration_count;
    uint64_t observed_duration_us;

    uint64_t expected_cycle_count;
    uint64_t disabled_cycle_count;
    uint64_t valid_cycle_count;
    uint64_t invalid_cycle_count;
    uint64_t observed_cycles;

    uint64_t expected_byte_count;
    uint64_t valid_byte_count;
    uint64_t invalid_byte_count;
    uint64_t observed_frame_payload_bytes;

    uint64_t acceptance_evaluated_count;
    uint64_t accepted_count;
    uint64_t rejected_count;
    uint64_t acceptance_unavailable_count;

    uint64_t commitment_function_count;
    uint64_t commitment_postcondition_valid_count;
    uint64_t commitment_postcondition_failed_count;
    uint64_t commitment_state_unavailable_count;

    uint64_t rollback_function_count;
    uint64_t rollback_returned_count;
    uint64_t rollback_postcondition_valid_count;
    uint64_t rollback_postcondition_failed_count;
    uint64_t rollback_state_unavailable_count;

    bool counter_overflow;
    bool duration_overflow;
    bool cycle_overflow;
    bool byte_overflow;

} iv_g_recovery_auth_totals_t;


typedef struct {

    uint64_t recovery_invocations;

    uint64_t coverage_complete_invocations;
    uint64_t coverage_incomplete_invocations;

    bool counter_overflow;

    iv_g_recovery_auth_totals_t operations[
        IV_G_REC_AUTH_OPERATION_COUNT
    ];

} iv_g_recovery_auth_aggregate_t;


/*
 * Protocol-task-owned accounting.
 *
 * Never reset these totals during reconnect,
 * ordinary key evolution or partial rekey.
 */
static iv_g_recovery_auth_aggregate_t
    iv_g_recovery_auth_cumulative = {0};

static bool
    iv_g_recovery_auth_invocation_coverage_complete = false;


/*
 * Saturating arithmetic retains the largest
 * representable partial total and marks overflow.
 */
static void iv_g_recovery_auth_add_u64(
    uint64_t *destination,
    uint64_t increment,
    bool *overflow)
{
    if (destination == NULL || overflow == NULL) {
        return;
    }

    if (increment > UINT64_MAX - *destination) {

        *destination = UINT64_MAX;
        *overflow = true;

    } else {

        *destination += increment;
    }
}


static void iv_g_recovery_auth_increment(
    uint64_t *destination,
    bool *overflow)
{
    iv_g_recovery_auth_add_u64(
        destination,
        1ULL,
        overflow
    );
}


static bool iv_g_recovery_auth_is_network_operation(
    iv_g_recovery_auth_operation_id_t operation)
{
    return
        operation == IV_G_REC_AUTH_PROOF_TRANSMISSION ||
        operation == IV_G_REC_AUTH_RESPONSE_RECEPTION;
}


static bool iv_g_recovery_auth_is_verification_operation(
    iv_g_recovery_auth_operation_id_t operation)
{
    return
        operation == IV_G_REC_AUTH_FALLBACK_VERIFICATION ||
        operation == IV_G_REC_AUTH_ACK_VERIFICATION;
}


static bool iv_g_recovery_auth_is_rollback_operation(
    iv_g_recovery_auth_operation_id_t operation)
{
    return
        operation == IV_G_REC_AUTH_CALLBACK_ROLLBACK ||
        operation == IV_G_REC_AUTH_CLEANUP_ROLLBACK;
}


/*
 * Accumulate exactly one observation slot per
 * operation category and recovery invocation.
 *
 * The existing recovery state machine executes
 * each of these categories at most once per
 * reconciliation invocation.
 */
static void iv_g_recovery_auth_accumulate_operation(
    iv_g_recovery_auth_operation_id_t operation,
    const iv_g_recovery_auth_observation_t *observation,
    iv_g_recovery_auth_totals_t *totals)
{
    if (observation == NULL || totals == NULL) {
        return;
    }

    if (!observation->executed) {

        iv_g_recovery_auth_increment(
            &totals->not_executed_count,
            &totals->counter_overflow
        );

        return;
    }

    iv_g_recovery_auth_increment(
        &totals->executed_count,
        &totals->counter_overflow
    );

    if (observation->completed) {

        iv_g_recovery_auth_increment(
            &totals->completed_count,
            &totals->counter_overflow
        );

        if (observation->operation_succeeded) {

            iv_g_recovery_auth_increment(
                &totals->successful_count,
                &totals->counter_overflow
            );

        } else {

            iv_g_recovery_auth_increment(
                &totals->failed_count,
                &totals->counter_overflow
            );
        }

    } else {

        iv_g_recovery_auth_increment(
            &totals->incomplete_count,
            &totals->counter_overflow
        );
    }

    /*
     * Retain valid duration observations regardless
     * of the cryptographic or protocol outcome.
     */
    if (observation->completed &&
        observation->timing_valid &&
        observation->duration_us >= 0) {

        iv_g_recovery_auth_increment(
            &totals->valid_duration_count,
            &totals->counter_overflow
        );

        iv_g_recovery_auth_add_u64(
            &totals->observed_duration_us,
            (uint64_t)observation->duration_us,
            &totals->duration_overflow
        );

    } else {

        iv_g_recovery_auth_increment(
            &totals->invalid_duration_count,
            &totals->counter_overflow
        );
    }

    /*
     * Network waiting and rejected callback entry
     * deliberately disable processor measurement.
     */
    if (observation->cycle_measurement_expected) {

        iv_g_recovery_auth_increment(
            &totals->expected_cycle_count,
            &totals->counter_overflow
        );

        if (observation->completed &&
            iv_g_cycle_result_valid(
                &observation->cycles)) {

            iv_g_recovery_auth_increment(
                &totals->valid_cycle_count,
                &totals->counter_overflow
            );

            iv_g_recovery_auth_add_u64(
                &totals->observed_cycles,
                (uint64_t)observation->cycles.cycles,
                &totals->cycle_overflow
            );

        } else {

            iv_g_recovery_auth_increment(
                &totals->invalid_cycle_count,
                &totals->counter_overflow
            );
        }

    } else {

        iv_g_recovery_auth_increment(
            &totals->disabled_cycle_count,
            &totals->counter_overflow
        );
    }

    /*
     * Count complete frame-payload bytes only.
     *
     * Failed or partially transferred frames
     * have unavailable byte counts.
     */
    if (iv_g_recovery_auth_is_network_operation(
            operation)) {

        iv_g_recovery_auth_increment(
            &totals->expected_byte_count,
            &totals->counter_overflow
        );

        if (observation->completed &&
            observation->byte_count_valid) {

            iv_g_recovery_auth_increment(
                &totals->valid_byte_count,
                &totals->counter_overflow
            );

            iv_g_recovery_auth_add_u64(
                &totals->observed_frame_payload_bytes,
                observation->observed_bytes,
                &totals->byte_overflow
            );

        } else {

            iv_g_recovery_auth_increment(
                &totals->invalid_byte_count,
                &totals->counter_overflow
            );
        }
    }

    /*
     * Cryptographic verification success and
     * protocol acceptance remain independent.
     */
    if (iv_g_recovery_auth_is_verification_operation(
            operation)) {

        if (observation->protocol_acceptance_evaluated) {

            iv_g_recovery_auth_increment(
                &totals->acceptance_evaluated_count,
                &totals->counter_overflow
            );

            if (observation->protocol_accepted) {

                iv_g_recovery_auth_increment(
                    &totals->accepted_count,
                    &totals->counter_overflow
                );

            } else {

                iv_g_recovery_auth_increment(
                    &totals->rejected_count,
                    &totals->counter_overflow
                );
            }

        } else {

            iv_g_recovery_auth_increment(
                &totals->acceptance_unavailable_count,
                &totals->counter_overflow
            );
        }
    }

    /*
     * Distinguish commitment callback entry from
     * actual state replacement work.
     */
    if (operation ==
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT) {

        if (observation->commitment_function_invoked) {

            iv_g_recovery_auth_increment(
                &totals->commitment_function_count,
                &totals->counter_overflow
            );

            if (!observation->commitment_state_observed) {

                iv_g_recovery_auth_increment(
                    &totals->commitment_state_unavailable_count,
                    &totals->counter_overflow
                );

            } else if (
                observation->
                    candidate_commit_postcondition_satisfied) {

                iv_g_recovery_auth_increment(
                    &totals->commitment_postcondition_valid_count,
                    &totals->counter_overflow
                );

            } else {

                iv_g_recovery_auth_increment(
                    &totals->commitment_postcondition_failed_count,
                    &totals->counter_overflow
                );
            }
        }
    }

    /*
     * Rollback completion is not an independently
     * verified cryptographic success.
     */
    if (iv_g_recovery_auth_is_rollback_operation(
            operation)) {

        if (observation->rollback_function_invoked) {

            iv_g_recovery_auth_increment(
                &totals->rollback_function_count,
                &totals->counter_overflow
            );

            if (observation->rollback_function_returned) {

                iv_g_recovery_auth_increment(
                    &totals->rollback_returned_count,
                    &totals->counter_overflow
                );
            }

            if (!observation->rollback_state_observed) {

                iv_g_recovery_auth_increment(
                    &totals->rollback_state_unavailable_count,
                    &totals->counter_overflow
                );

            } else if (
                observation->rollback_postcondition_satisfied) {

                iv_g_recovery_auth_increment(
                    &totals->rollback_postcondition_valid_count,
                    &totals->counter_overflow
                );

            } else {

                iv_g_recovery_auth_increment(
                    &totals->rollback_postcondition_failed_count,
                    &totals->counter_overflow
                );
            }
        }
    }
}


/*
 * Cross-check observations against the independent
 * bounded recovery executor work accounting.
 *
 * Coverage does not imply valid timing, valid cycles
 * or successful cryptographic reconciliation.
 */
static bool iv_g_recovery_auth_check_coverage(
    const iv_g_recovery_work_measurement_t *work)
{
    if (work == NULL) {
        return false;
    }

    const iv_g_recovery_auth_observation_t *observations =
        iv_g_recovery_auth_observations;

    const iv_g_recovery_auth_observation_t *probe =
        &observations[
            IV_G_REC_AUTH_PROBE_ENCRYPTION
        ];

    const iv_g_recovery_auth_observation_t *envelope =
        &observations[
            IV_G_REC_AUTH_ENVELOPE_GENERATION
        ];

    const iv_g_recovery_auth_observation_t *transmission =
        &observations[
            IV_G_REC_AUTH_PROOF_TRANSMISSION
        ];

    const iv_g_recovery_auth_observation_t *reception =
        &observations[
            IV_G_REC_AUTH_RESPONSE_RECEPTION
        ];

    const iv_g_recovery_auth_observation_t *fallback =
        &observations[
            IV_G_REC_AUTH_FALLBACK_VERIFICATION
        ];

    const iv_g_recovery_auth_observation_t *ack =
        &observations[
            IV_G_REC_AUTH_ACK_VERIFICATION
        ];

    const iv_g_recovery_auth_observation_t *commit =
        &observations[
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT
        ];

    const iv_g_recovery_auth_observation_t *rollback =
        &observations[
            IV_G_REC_AUTH_CALLBACK_ROLLBACK
        ];

    const iv_g_recovery_auth_observation_t *cleanup =
        &observations[
            IV_G_REC_AUTH_CLEANUP_ROLLBACK
        ];

    /*
     * Every entered operation must have a completed
     * observation, including failed operations.
     */
    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT;
         ++index) {

        if (observations[index].executed &&
            !observations[index].completed) {

            return false;
        }
    }

    /*
     * Candidate proof operation ordering.
     *
     * A callback may fail before probe encryption,
     * so callback entry does not always imply
     * execution of the first cryptographic operation.
     */
    if (probe->executed &&
        !work->candidate_verification_invoked) {

        return false;
    }

    if (envelope->executed !=
        (probe->executed &&
         probe->completed &&
         probe->operation_succeeded)) {

        return false;
    }

    if (transmission->executed !=
        (envelope->executed &&
         envelope->completed &&
         envelope->operation_succeeded)) {

        return false;
    }

    if (reception->executed !=
        (transmission->executed &&
         transmission->completed &&
         transmission->operation_succeeded)) {

        return false;
    }

    /*
     * A successfully received response must enter
     * exactly one of the two verification paths.
     */
    if (fallback->executed && ack->executed) {
        return false;
    }

    if ((fallback->executed || ack->executed) !=
        (reception->executed &&
         reception->completed &&
         reception->operation_succeeded)) {

        return false;
    }

    if (fallback->executed &&
        fallback->operation_succeeded !=
            fallback->protocol_acceptance_evaluated) {

        return false;
    }

    if (ack->executed &&
        ack->operation_succeeded !=
            ack->protocol_acceptance_evaluated) {

        return false;
    }

    /*
     * Successful candidate verification requires
     * an authentic and accepted candidate ACK.
     */
    if (work->candidate_verification_succeeded !=
        (ack->executed &&
         ack->completed &&
         ack->operation_succeeded &&
         ack->protocol_acceptance_evaluated &&
         ack->protocol_accepted)) {

        return false;
    }

    /*
     * Compare independent commitment observations.
     */
    if (commit->executed !=
        work->candidate_commit_invoked) {

        return false;
    }

    if (work->candidate_commit_succeeded !=
        (commit->executed &&
         commit->completed &&
         commit->operation_succeeded)) {

        return false;
    }

    /*
     * The existing bounded executor invokes at
     * most one rollback callback per execution.
     */
    if (work->rollback_callbacks_invoked !=
        (rollback->executed ? 1U : 0U)) {

        return false;
    }

    /*
     * Direct cleanup has its own observation slot.
     * It is not counted as an executor callback.
     */
    if (cleanup->executed &&
        (!cleanup->rollback_function_invoked ||
         !cleanup->rollback_function_returned)) {

        return false;
    }

    return true;
}


/*
 * Finalize exactly once after reconciliation cleanup.
 *
 * Includes successful, failed, already-synchronized
 * and direct partial-rekey reconciliation paths.
 */
static void iv_g_recovery_auth_finalize_invocation(
    const iv_g_recovery_work_measurement_t *work)
{
    iv_g_recovery_auth_invocation_coverage_complete =
        iv_g_recovery_auth_check_coverage(work);

    iv_g_recovery_auth_increment(
        &iv_g_recovery_auth_cumulative.recovery_invocations,
        &iv_g_recovery_auth_cumulative.counter_overflow
    );

    if (iv_g_recovery_auth_invocation_coverage_complete) {

        iv_g_recovery_auth_increment(
            &iv_g_recovery_auth_cumulative.
                coverage_complete_invocations,
            &iv_g_recovery_auth_cumulative.counter_overflow
        );

    } else {

        iv_g_recovery_auth_increment(
            &iv_g_recovery_auth_cumulative.
                coverage_incomplete_invocations,
            &iv_g_recovery_auth_cumulative.counter_overflow
        );
    }

    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT;
         ++index) {

        iv_g_recovery_auth_accumulate_operation(
            (iv_g_recovery_auth_operation_id_t)index,
            &iv_g_recovery_auth_observations[index],
            &iv_g_recovery_auth_cumulative.operations[index]
        );
    }
}


/*
 * IV-G(c): Complete deferred recovery telemetry record.
 *
 * All observations are copied by value.
 *
 * No session keys, candidate states, DRBG seeds,
 * plaintext packets or cryptographic buffers are retained.
 */
typedef struct {

    uint64_t boot_counter;
    uint64_t recovery_invocation_id;

    int recovery_path;

    bool authenticated_sync_response_received;

    uint64_t minimum_control_interval_id;
    uint64_t authorized_control_interval_id;

    uint64_t initial_epoch;
    uint64_t target_epoch;
    uint64_t resulting_epoch;

    bool resulting_epoch_valid;

    uint32_t authorized_replay_depth;

    bool bounded_execution_invoked;
    int bounded_execution_result;

    bool partial_rekey_invoked;
    int partial_rekey_result;

    bool reconciliation_success;
    int result;

    int64_t started_at_us;
    int64_t ended_at_us;
    int64_t duration_us;

    bool timing_valid;

    /*
     * Final local authenticated-budget snapshot.
     */
    bool budget_snapshot_valid;

    uint64_t budget_interval_id;

    uint32_t recovery_attempts_this_interval;
    uint32_t recovery_attempts_remaining;

    uint32_t partial_rekeys_this_interval;
    uint32_t partial_rekeys_remaining;

    /*
     * Independent execution and reconstruction accounting.
     */
    iv_g_recovery_accounting_t accounting;

    iv_g_recovery_work_measurement_t work;

    iv_g_recovery_work_totals_t cumulative_work;

    /*
     * Deterministic reconstruction component observations.
     */
    iv_g_recovery_component_aggregate_t invocation_components;

    iv_g_recovery_component_aggregate_t cumulative_components;

    bool component_coverage_complete;

    bool cumulative_component_coverage_complete;

    /*
     * Recovery proof, response authentication,
     * commitment and rollback observations.
     */
    iv_g_recovery_auth_observation_t auth_operations[
        IV_G_REC_AUTH_OPERATION_COUNT
    ];

    iv_g_recovery_auth_aggregate_t cumulative_auth;

    bool auth_coverage_complete;

    /*
     * Physical energy-window and elapsed-time observations.
     *
     * These windows may overlap. They must not be
     * summed as independent energy costs.
     */
    iv_g_operation_observation_t recovery_observation;

    iv_g_operation_observation_t synchronization_exchange;

    iv_g_operation_observation_t candidate_initialization;

    iv_g_operation_observation_t bounded_execution;

    iv_g_operation_observation_t partial_rekey_observation;

    int recovery_observation_result;

    int synchronization_exchange_result;

    int candidate_initialization_result;

    /*
     * Deferred publication diagnostics.
     */
    uint64_t queue_submitted_count;

    uint64_t queue_dropped_count;

    bool queue_counter_overflow;

    int64_t queued_at_us;

} iv_g_recovery_telemetry_t;


/*
 * Recovery records are substantially larger than
 * ordinary forward-key-update records.
 *
 * Keep the queue bounded and avoid allocating complete
 * recovery records on either task's stack.
 */
#define IV_G_RECOVERY_TELEMETRY_QUEUE_LENGTH 2U

#define IV_G_RECOVERY_TELEMETRY_DIAGNOSTIC_PERIOD_US \
    1000000LL


static QueueHandle_t
    iv_g_recovery_telemetry_queue = NULL;


static portMUX_TYPE iv_g_recovery_telemetry_lock =
    portMUX_INITIALIZER_UNLOCKED;


/*
 * Producer workspace: protocol-task ownership only.
 */
static iv_g_recovery_telemetry_t
    iv_g_recovery_telemetry_producer = {0};


/*
 * Consumer workspace: telemetry-task ownership only.
 */
static iv_g_recovery_telemetry_t
    iv_g_recovery_telemetry_consumer = {0};


static uint64_t
    iv_g_recovery_telemetry_submitted_count = 0ULL;

static uint64_t
    iv_g_recovery_telemetry_dropped_count = 0ULL;

static bool
    iv_g_recovery_telemetry_counter_overflow = false;


/*
 * Initialize before starting the protocol producer.
 *
 * Allocation failure disables deferred recovery
 * publication without modifying cryptographic state.
 */
static int iv_g_recovery_telemetry_queue_initialize(void)
{
    if (iv_g_recovery_telemetry_queue != NULL) {
        return 0;
    }

    iv_g_recovery_telemetry_queue =
        xQueueCreate(
            IV_G_RECOVERY_TELEMETRY_QUEUE_LENGTH,
            sizeof(iv_g_recovery_telemetry_t)
        );

    if (iv_g_recovery_telemetry_queue == NULL) {
        return -1;
    }

    return 0;
}


/*
 * Startup-failure cleanup only.
 *
 * Must not be called after the protocol producer
 * or telemetry consumer begins using the queue.
 */
static void iv_g_recovery_telemetry_queue_destroy(void)
{
    if (iv_g_recovery_telemetry_queue != NULL) {

        vQueueDelete(
            iv_g_recovery_telemetry_queue
        );

        iv_g_recovery_telemetry_queue = NULL;
    }
}


/*
 * Prepare the producer-owned snapshot.
 *
 * The previous queued record is independent because
 * FreeRTOS copies the complete record into queue storage.
 *
 * Only the protocol task may call this function.
 */
static iv_g_recovery_telemetry_t *
iv_g_recovery_telemetry_prepare(void)
{
    memset(
        &iv_g_recovery_telemetry_producer,
        0,
        sizeof(iv_g_recovery_telemetry_producer)
    );

    iv_g_recovery_telemetry_producer.initial_epoch =
        UINT64_MAX;

    iv_g_recovery_telemetry_producer.target_epoch =
        UINT64_MAX;

    iv_g_recovery_telemetry_producer.resulting_epoch =
        UINT64_MAX;

    iv_g_recovery_telemetry_producer.result = -1;

    iv_g_recovery_telemetry_producer.started_at_us = -1;

    iv_g_recovery_telemetry_producer.ended_at_us = -1;

    iv_g_recovery_telemetry_producer.duration_us = -1;

    iv_g_recovery_telemetry_producer.queued_at_us = -1;

    iv_g_recovery_telemetry_producer.bounded_execution_result =
        -1;

    iv_g_recovery_telemetry_producer.partial_rekey_result =
        -1;

    iv_g_recovery_telemetry_producer.recovery_observation_result =
        -1;

    iv_g_recovery_telemetry_producer.synchronization_exchange_result =
        -1;

    iv_g_recovery_telemetry_producer.candidate_initialization_result =
        -1;

    return &iv_g_recovery_telemetry_producer;
}


/*
 * Submit a complete independent recovery snapshot.
 *
 * Only the protocol task submits records.
 *
 * A full or unavailable queue never causes a
 * protocol-task wait for queue capacity.
 */
static bool iv_g_recovery_telemetry_submit(
    iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return false;
    }

    record->queued_at_us =
        esp_timer_get_time();

    /*
     * Record the prospective successful-submission
     * count before the queue copies the snapshot.
     */
    portENTER_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );

    record->queue_submitted_count =
        iv_g_recovery_telemetry_submitted_count;

    record->queue_dropped_count =
        iv_g_recovery_telemetry_dropped_count;

    record->queue_counter_overflow =
        iv_g_recovery_telemetry_counter_overflow;

    if (record->queue_submitted_count < UINT64_MAX) {

        ++record->queue_submitted_count;

    } else {

        record->queue_counter_overflow = true;
    }

    portEXIT_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );

    BaseType_t submitted = pdFAIL;

    if (iv_g_recovery_telemetry_queue != NULL) {

        submitted = xQueueSend(
            iv_g_recovery_telemetry_queue,
            record,
            0
        );
    }

    /*
     * The queue owns a complete independent copy
     * following successful submission.
     */
    portENTER_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );

    if (submitted == pdPASS) {

        if (iv_g_recovery_telemetry_submitted_count <
                UINT64_MAX) {

            ++iv_g_recovery_telemetry_submitted_count;

        } else {

            iv_g_recovery_telemetry_counter_overflow =
                true;
        }

    } else {

        if (iv_g_recovery_telemetry_dropped_count <
                UINT64_MAX) {

            ++iv_g_recovery_telemetry_dropped_count;

        } else {

            iv_g_recovery_telemetry_counter_overflow =
                true;
        }
    }

    portEXIT_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );

    return submitted == pdPASS;
}


/*
 * Read diagnostic counters independently of the
 * cryptographic and continuous physical energy state.
 *
 * Counter snapshots are not atomic with queue depth.
 */
static void iv_g_recovery_telemetry_read_counters(
    uint64_t *submitted_count,
    uint64_t *dropped_count,
    bool *counter_overflow)
{
    portENTER_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );

    if (submitted_count != NULL) {

        *submitted_count =
            iv_g_recovery_telemetry_submitted_count;
    }

    if (dropped_count != NULL) {

        *dropped_count =
            iv_g_recovery_telemetry_dropped_count;
    }

    if (counter_overflow != NULL) {

        *counter_overflow =
            iv_g_recovery_telemetry_counter_overflow;
    }

    portEXIT_CRITICAL(
        &iv_g_recovery_telemetry_lock
    );
}


static void iv_g_recovery_auth_reset(void)
{
    iv_g_recovery_auth_invocation_coverage_complete =
        false;

    memset(
        iv_g_recovery_auth_observations,
        0,
        sizeof(iv_g_recovery_auth_observations)
    );

    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT;
         ++index) {

        iv_g_recovery_auth_observation_t *observation =
            &iv_g_recovery_auth_observations[index];

        observation->operation_result = -1;

        observation->started_at_us = -1;

        observation->ended_at_us = -1;

        observation->duration_us = -1;

        observation->commitment_target_epoch = UINT64_MAX;

        observation->active_epoch_before = UINT64_MAX;

        observation->active_epoch_after = UINT64_MAX;

        observation->cycles =
            iv_g_cycle_result_unexecuted();
    }
}


/*
 * Begin one operation measurement.
 *
 * The caller explicitly determines whether processor
 * counter measurement is appropriate.
 *
 * Network-dependent operations will use duration
 * measurement without interpreting waiting time
 * as cryptographic processor work.
 */
static void iv_g_recovery_auth_begin(
    iv_g_recovery_auth_stamp_t *stamp,
    iv_g_recovery_auth_operation_id_t operation,
    bool measure_cycles)
{
    if (stamp == NULL) {
        return;
    }

    memset(stamp, 0, sizeof(*stamp));

    if ((unsigned int)operation >=
        (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT) {

        return;
    }

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[operation];

    observation->executed = true;

    observation->completed = false;

    observation->timing_valid = false;

    observation->operation_succeeded = false;

    observation->operation_result = -1;

    observation->ended_at_us = -1;

    observation->duration_us = -1;

    observation->cycles =
        iv_g_cycle_result_unexecuted();

    observation->byte_count_valid = false;

    observation->observed_bytes = 0ULL;

    observation->protocol_acceptance_evaluated = false;

    observation->protocol_accepted = false;

    observation->commitment_state_observed = false;

    observation->commitment_function_invoked = false;

    observation->commitment_target_epoch = UINT64_MAX;

    observation->active_epoch_before_valid = false;

    observation->active_epoch_before = UINT64_MAX;

    observation->active_epoch_after_valid = false;

    observation->active_epoch_after = UINT64_MAX;

    observation->candidate_initialized_before = false;

    observation->candidate_initialized_after = false;

    observation->candidate_commit_postcondition_satisfied =
        false;

    observation->rollback_function_invoked = false;

    observation->rollback_function_returned = false;

    observation->rollback_state_observed = false;

    observation->rollback_context_initialized_before = false;

    observation->rollback_candidate_initialized_before = false;

    observation->rollback_context_initialized_after = false;

    observation->rollback_candidate_initialized_after = false;

    observation->rollback_postcondition_satisfied = false;

    observation->cycle_measurement_expected =
        measure_cycles;

    stamp->started_at_us = esp_timer_get_time();

    observation->started_at_us =
        stamp->started_at_us;

    stamp->active = true;

    if (measure_cycles) {

        iv_g_cycle_begin(&stamp->cycle_stamp);
    }
}


/*
 * Close one operation measurement immediately
 * after the actual operation returns.
 *
 * Measurement validity never changes the
 * cryptographic operation result.
 */
/*
 * Record the final protocol-level acceptance of an
 * authenticated response.
 *
 * This diagnostic observation cannot authorize
 * recovery or change the existing protocol decision.
 */
static void iv_g_recovery_auth_record_acceptance(
    iv_g_recovery_auth_operation_id_t operation,
    bool accepted)
{
    if ((unsigned int)operation >=
        (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT) {

        return;
    }

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[operation];

    if (!observation->executed ||
        !observation->completed ||
        !observation->operation_succeeded) {

        return;
    }

    observation->protocol_acceptance_evaluated = true;

    observation->protocol_accepted = accepted;
}


static void iv_g_recovery_auth_end(
    iv_g_recovery_auth_stamp_t *stamp,
    iv_g_recovery_auth_operation_id_t operation,
    int operation_result,
    bool operation_succeeded,
    bool measure_cycles)
{
    if (stamp == NULL ||
        !stamp->active ||
        (unsigned int)operation >=
            (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT) {

        return;
    }

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[operation];

    if (measure_cycles) {

        observation->cycles =
            iv_g_cycle_end(&stamp->cycle_stamp);
    }

    observation->ended_at_us =
        esp_timer_get_time();

    observation->timing_valid =
        stamp->started_at_us > 0 &&
        observation->ended_at_us >=
            stamp->started_at_us;

    observation->duration_us =
        observation->timing_valid
            ? observation->ended_at_us -
                stamp->started_at_us
            : -1;

    observation->operation_result =
        operation_result;

    observation->operation_succeeded =
        operation_succeeded;

    observation->completed = true;

    stamp->active = false;
}


/*
 * Record successfully transferred frame-payload bytes.
 *
 * A failed socket operation may have transferred
 * part of a frame. Without lower-level byte accounting,
 * its transferred-byte count remains unavailable.
 *
 * This function does not estimate TCP/IP overhead,
 * Wi-Fi retransmissions or physical radio traffic.
 */
static void iv_g_recovery_auth_record_frame_bytes(
    iv_g_recovery_auth_operation_id_t operation,
    size_t frame_payload_bytes,
    bool complete_frame_transferred)
{
    if ((unsigned int)operation >=
        (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT) {

        return;
    }

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[operation];

    if (!observation->executed ||
        !observation->completed) {

        return;
    }

    observation->byte_count_valid =
        complete_frame_transferred &&
        observation->operation_succeeded;

    observation->observed_bytes =
        observation->byte_count_valid
            ? (uint64_t)frame_payload_bytes
            : 0ULL;
}





/*
 * Publish non-secret recovery component observations.
 *
 * Publication remains synchronous until G11-4G-6.
 */
/*
 * Deferred recovery reconstruction component publisher.
 *
 * Called by the shared telemetry consumer using
 * copied invocation-local and cumulative aggregates.
 *
 * Retained because both publication scopes require it.
 */
static void iv_g_recovery_publish_components(
    const iv_g_recovery_component_aggregate_t *aggregate,
    const char *scope,
    uint64_t recovery_invocation_id,
    bool observation_coverage_complete)
{
    if (aggregate == NULL || scope == NULL) {
        return;
    }

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_COMPONENT_SUMMARY: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "scope=%s, "
        "replay_observations=%" PRIu64 ", "
        "successful_replays=%" PRIu64 ", "
        "failed_replays=%" PRIu64 ", "
        "advancement_invocations=%" PRIu64 ", "
        "successful_advancements=%" PRIu64 ", "
        "failed_advancements=%" PRIu64 ", "
        "observation_coverage_complete=%d, "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        boot_counter,
        recovery_invocation_id,
        scope,
        aggregate->replay_observations,
        aggregate->successful_replays,
        aggregate->failed_replays,
        aggregate->advancement_invocations,
        aggregate->successful_advancements,
        aggregate->failed_advancements,
        observation_coverage_complete ? 1 : 0,
        aggregate->counter_overflow ? 1 : 0
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_WHITENING_SUMMARY: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "scope=%s, "
        "whitening_selected=%" PRIu64 ", "
        "whitening_not_selected=%" PRIu64 ", "
        "whitening_decision_unavailable=%" PRIu64 ", "
        "aes_success=%" PRIu64 ", "
        "aes_failure=%" PRIu64 ", "
        "aes_outcome_unavailable=%" PRIu64 ", "
        "whitening_applied=%" PRIu64 ", "
        "whitening_not_applied=%" PRIu64 ", "
        "whitening_application_unavailable=%" PRIu64 ", "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        boot_counter,
        recovery_invocation_id,
        scope,
        aggregate->whitening_selected_count,
        aggregate->whitening_not_selected_count,
        aggregate->whitening_decision_unavailable_count,
        aggregate->aes_success_count,
        aggregate->aes_failure_count,
        aggregate->aes_outcome_unavailable_count,
        aggregate->whitening_applied_count,
        aggregate->whitening_not_applied_count,
        aggregate->whitening_application_unavailable_count,
        aggregate->counter_overflow ? 1 : 0
    );

    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_COMPONENT_COUNT;
         ++index) {

        const iv_g_recovery_component_totals_t *component =
            &aggregate->components[index];

        const bool duration_complete =
            observation_coverage_complete &&
            !aggregate->counter_overflow &&
            iv_g_recovery_component_duration_complete(
                component
            );

        const bool cycles_complete =
            observation_coverage_complete &&
            !aggregate->counter_overflow &&
            iv_g_recovery_component_cycles_complete(
                component
            );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_COMPONENT_OBSERVATION: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "scope=%s, "
            "component=%s, "
            "executed_count=%" PRIu64 ", "
            "not_executed_count=%" PRIu64 ", "
            "valid_duration_count=%" PRIu64 ", "
            "invalid_duration_count=%" PRIu64 ", "
            "valid_cycle_count=%" PRIu64 ", "
            "invalid_cycle_count=%" PRIu64 ", "
            "observed_duration_us=%" PRIu64 ", "
            "observed_cycles=%" PRIu64 ", "
            "duration_complete=%d, "
            "cycles_complete=%d, "
            "counter_overflow=%d, "
            "duration_overflow=%d, "
            "cycle_overflow=%d, "
            "exclusive_cpu_cycles=0, "
            "isolated_energy_measured=0",
            CONFIG_DEVICE_ID,
            boot_counter,
            recovery_invocation_id,
            scope,
            iv_g_recovery_component_name(
                (iv_g_recovery_component_id_t)index
            ),
            component->executed_count,
            component->not_executed_count,
            component->valid_duration_count,
            component->invalid_duration_count,
            component->valid_cycle_count,
            component->invalid_cycle_count,
            component->observed_duration_us,
            component->observed_cycles,
            duration_complete ? 1 : 0,
            cycles_complete ? 1 : 0,
            component->counter_overflow ? 1 : 0,
            component->duration_overflow ? 1 : 0,
            component->cycle_overflow ? 1 : 0
        );
    }
}



static const char *iv_g_recovery_auth_operation_name(
    iv_g_recovery_auth_operation_id_t operation)
{
    switch (operation) {
    case IV_G_REC_AUTH_PROBE_ENCRYPTION:
        return "PROBE_ENCRYPTION";

    case IV_G_REC_AUTH_ENVELOPE_GENERATION:
        return "ENVELOPE_GENERATION";

    case IV_G_REC_AUTH_PROOF_TRANSMISSION:
        return "PROOF_TRANSMISSION";

    case IV_G_REC_AUTH_RESPONSE_RECEPTION:
        return "RESPONSE_RECEPTION";

    case IV_G_REC_AUTH_FALLBACK_VERIFICATION:
        return "FALLBACK_VERIFICATION";

    case IV_G_REC_AUTH_ACK_VERIFICATION:
        return "ACK_VERIFICATION";

    case IV_G_REC_AUTH_CANDIDATE_COMMITMENT:
        return "CANDIDATE_COMMITMENT";

    case IV_G_REC_AUTH_CALLBACK_ROLLBACK:
        return "CALLBACK_ROLLBACK";

    case IV_G_REC_AUTH_CLEANUP_ROLLBACK:
        return "CLEANUP_ROLLBACK";

    default:
        return "UNKNOWN";
    }
}


static void iv_g_recovery_telemetry_publish_execution(
    const iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_EXECUTION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "recovery_path=%d, "
        "authenticated_response_received=%d, "
        "minimum_control_interval_id=%" PRIu64 ", "
        "authorized_control_interval_id=%" PRIu64 ", "
        "initial_epoch=%" PRIu64 ", "
        "target_epoch=%" PRIu64 ", "
        "resulting_epoch=%" PRIu64 ", "
        "resulting_epoch_valid=%d, "
        "authorized_replay_depth=%" PRIu32 ", "
        "bounded_execution_invoked=%d, "
        "bounded_execution_result=%d, "
        "partial_rekey_invoked=%d, "
        "partial_rekey_result=%d, "
        "reconciliation_success=%d, "
        "result=%d, "
        "started_at_us=%" PRId64 ", "
        "ended_at_us=%" PRId64 ", "
        "duration_us=%" PRId64 ", "
        "timing_valid=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (int)(record->recovery_path),
        (record->authenticated_sync_response_received) ? 1 : 0,
        (uint64_t)(record->minimum_control_interval_id),
        (uint64_t)(record->authorized_control_interval_id),
        (uint64_t)(record->initial_epoch),
        (uint64_t)(record->target_epoch),
        (uint64_t)(record->resulting_epoch),
        (record->resulting_epoch_valid) ? 1 : 0,
        (uint32_t)(record->authorized_replay_depth),
        (record->bounded_execution_invoked) ? 1 : 0,
        (int)(record->bounded_execution_result),
        (record->partial_rekey_invoked) ? 1 : 0,
        (int)(record->partial_rekey_result),
        (record->reconciliation_success) ? 1 : 0,
        (int)(record->result),
        (int64_t)(record->started_at_us),
        (int64_t)(record->ended_at_us),
        (int64_t)(record->duration_us),
        (record->timing_valid) ? 1 : 0
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_ACCOUNTING: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "invocations=%" PRIu64 ", "
        "successful_reconciliations=%" PRIu64 ", "
        "failed_reconciliations=%" PRIu64 ", "
        "already_synchronized=%" PRIu64 ", "
        "bounded_execution_invocations=%" PRIu64 ", "
        "bounded_execution_successes=%" PRIu64 ", "
        "bounded_execution_failures=%" PRIu64 ", "
        "direct_partial_rekey_invocations=%" PRIu64 ", "
        "fallback_partial_rekey_invocations=%" PRIu64 ", "
        "counter_saturated=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (uint64_t)(record->accounting.invocations),
        (uint64_t)(record->accounting.successful_reconciliations),
        (uint64_t)(record->accounting.failed_reconciliations),
        (uint64_t)(record->accounting.already_synchronized),
        (uint64_t)(record->accounting.bounded_execution_invocations),
        (uint64_t)(record->accounting.bounded_execution_successes),
        (uint64_t)(record->accounting.bounded_execution_failures),
        (uint64_t)(record->accounting.direct_partial_rekey_invocations),
        (uint64_t)(record->accounting.fallback_partial_rekey_invocations),
        (record->accounting.invocations == UINT64_MAX) ? 1 : 0
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_BUDGET_OBSERVATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "snapshot_valid=%d, "
        "control_interval_id=%" PRIu64 ", "
        "attempts_this_interval=%" PRIu32 ", "
        "recovery_attempts_remaining=%" PRIu32 ", "
        "partial_rekeys_this_interval=%" PRIu32 ", "
        "partial_rekeys_remaining=%" PRIu32 "",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (record->budget_snapshot_valid) ? 1 : 0,
        (uint64_t)(record->budget_interval_id),
        (uint32_t)(record->recovery_attempts_this_interval),
        (uint32_t)(record->recovery_attempts_remaining),
        (uint32_t)(record->partial_rekeys_this_interval),
        (uint32_t)(record->partial_rekeys_remaining)
    );
}



static void iv_g_recovery_telemetry_publish_work(
    const iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_REPLAY_WORK: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "execution_entered=%d, "
        "requested_epochs_valid=%d, "
        "requested_missing_epochs=%" PRIu64 ", "
        "supplied_maximum_depth=%" PRIu32 ", "
        "replay_authorization_consumed=%d, "
        "replay_callbacks_invoked=%" PRIu64 ", "
        "replay_callbacks_succeeded=%" PRIu64 ", "
        "replay_callbacks_failed=%" PRIu64 ", "
        "reconstructed_epochs=%" PRIu64 ", "
        "committed_epochs=%" PRIu64 ", "
        "discarded_reconstructed_epochs=%" PRIu64 ", "
        "candidate_verification_invoked=%d, "
        "candidate_verification_succeeded=%d, "
        "candidate_commit_invoked=%d, "
        "candidate_commit_succeeded=%d, "
        "rollback_callbacks_invoked=%" PRIu32 ", "
        "bounded_execution_result=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (record->work.execution_entered) ? 1 : 0,
        (record->work.requested_epochs_valid) ? 1 : 0,
        (uint64_t)(record->work.requested_missing_epochs),
        (uint32_t)(record->work.supplied_maximum_depth),
        (record->work.replay_authorization_consumed) ? 1 : 0,
        (uint64_t)(record->work.replay_callbacks_invoked),
        (uint64_t)(record->work.replay_callbacks_succeeded),
        (uint64_t)(record->work.replay_callbacks_failed),
        (uint64_t)(record->work.reconstructed_epochs),
        (uint64_t)(record->work.committed_epochs),
        (uint64_t)(record->work.discarded_reconstructed_epochs),
        (record->work.candidate_verification_invoked) ? 1 : 0,
        (record->work.candidate_verification_succeeded) ? 1 : 0,
        (record->work.candidate_commit_invoked) ? 1 : 0,
        (record->work.candidate_commit_succeeded) ? 1 : 0,
        (uint32_t)(record->work.rollback_callbacks_invoked),
        (int)(record->bounded_execution_result)
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_CUMULATIVE_WORK: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "measured_executions=%" PRIu64 ", "
        "valid_requested_distances=%" PRIu64 ", "
        "requested_missing_epochs=%" PRIu64 ", "
        "replay_authorizations_consumed=%" PRIu64 ", "
        "replay_callbacks_invoked=%" PRIu64 ", "
        "replay_callbacks_succeeded=%" PRIu64 ", "
        "replay_callbacks_failed=%" PRIu64 ", "
        "reconstructed_epochs=%" PRIu64 ", "
        "committed_epochs=%" PRIu64 ", "
        "discarded_reconstructed_epochs=%" PRIu64 ", "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (uint64_t)(record->cumulative_work.measured_executions),
        (uint64_t)(record->cumulative_work.valid_requested_distances),
        (uint64_t)(record->cumulative_work.requested_missing_epochs),
        (uint64_t)(record->cumulative_work.replay_authorizations_consumed),
        (uint64_t)(record->cumulative_work.replay_callbacks_invoked),
        (uint64_t)(record->cumulative_work.replay_callbacks_succeeded),
        (uint64_t)(record->cumulative_work.replay_callbacks_failed),
        (uint64_t)(record->cumulative_work.reconstructed_epochs),
        (uint64_t)(record->cumulative_work.committed_epochs),
        (uint64_t)(record->cumulative_work.discarded_reconstructed_epochs),
        (record->cumulative_work.counter_overflow) ? 1 : 0
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_CUMULATIVE_CANDIDATE_WORK: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "verification_invocations=%" PRIu64 ", "
        "verification_successes=%" PRIu64 ", "
        "verification_failures=%" PRIu64 ", "
        "commit_invocations=%" PRIu64 ", "
        "commit_successes=%" PRIu64 ", "
        "commit_failures=%" PRIu64 ", "
        "rollback_invocations=%" PRIu64 ", "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (uint64_t)(record->cumulative_work.candidate_verification_invocations),
        (uint64_t)(record->cumulative_work.candidate_verification_successes),
        (uint64_t)(record->cumulative_work.candidate_verification_failures),
        (uint64_t)(record->cumulative_work.candidate_commit_invocations),
        (uint64_t)(record->cumulative_work.candidate_commit_successes),
        (uint64_t)(record->cumulative_work.candidate_commit_failures),
        (uint64_t)(record->cumulative_work.rollback_callbacks_invoked),
        (record->cumulative_work.counter_overflow) ? 1 : 0
    );

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_COMPONENT_COVERAGE: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "bounded_execution_invoked=%d, "
        "expected_replay_observations=%" PRIu64 ", "
        "actual_replay_observations=%" PRIu64 ", "
        "successful_replays=%" PRIu64 ", "
        "failed_replays=%" PRIu64 ", "
        "coverage_complete=%d, "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (record->bounded_execution_invoked) ? 1 : 0,
        (uint64_t)(record->work.replay_callbacks_invoked),
        (uint64_t)(record->invocation_components.replay_observations),
        (uint64_t)(record->invocation_components.successful_replays),
        (uint64_t)(record->invocation_components.failed_replays),
        (record->component_coverage_complete) ? 1 : 0,
        (record->invocation_components.counter_overflow) ? 1 : 0
    );

    if (record->bounded_execution_invoked) {

        iv_g_recovery_publish_components(
            &record->invocation_components,
            "INVOCATION",
            record->recovery_invocation_id,
            record->component_coverage_complete
        );

        iv_g_recovery_publish_components(
            &record->cumulative_components,
            "BOOT_CUMULATIVE",
            record->recovery_invocation_id,
            record->cumulative_component_coverage_complete
        );
    }
}



static void iv_g_recovery_telemetry_publish_operation(
    const iv_g_recovery_telemetry_t *record,
    iv_g_recovery_auth_operation_id_t operation)
{
    if (record == NULL ||
        (unsigned int)operation >=
            (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT) {

        return;
    }

    const char *operation_name =
        iv_g_recovery_auth_operation_name(operation);

    const iv_g_recovery_auth_observation_t *observation =
        &record->auth_operations[operation];

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_AUTH_OPERATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "operation=%s, "
        "executed=%d, "
        "completed=%d, "
        "timing_valid=%d, "
        "operation_succeeded=%d, "
        "cycle_measurement_expected=%d, "
        "byte_count_valid=%d, "
        "protocol_acceptance_evaluated=%d, "
        "protocol_accepted=%d, "
        "operation_result=%d, "
        "started_at_us=%" PRId64 ", "
        "ended_at_us=%" PRId64 ", "
        "duration_us=%" PRId64 ", "
        "cycles=%" PRId64 ", "
        "cycle_status=%d, "
        "cycle_valid=%d, "
        "start_core=%d, "
        "end_core=%d, "
        "observed_frame_payload_bytes=%" PRIu64 ", "
        "exclusive_cpu_cycles=%d, "
        "isolated_energy_measured=%d, "
        "physical_radio_bytes_measured=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        operation_name,
        (observation->executed) ? 1 : 0,
        (observation->completed) ? 1 : 0,
        (observation->timing_valid) ? 1 : 0,
        (observation->operation_succeeded) ? 1 : 0,
        (observation->cycle_measurement_expected) ? 1 : 0,
        (observation->byte_count_valid) ? 1 : 0,
        (observation->protocol_acceptance_evaluated) ? 1 : 0,
        (observation->protocol_accepted) ? 1 : 0,
        (int)(observation->operation_result),
        (int64_t)(observation->started_at_us),
        (int64_t)(observation->ended_at_us),
        (int64_t)(observation->duration_us),
        (int64_t)(observation->cycles.cycles),
        (int)(observation->cycles.status),
        (iv_g_cycle_result_valid(&observation->cycles)) ? 1 : 0,
        (int)(observation->cycles.start_core),
        (int)(observation->cycles.end_core),
        (uint64_t)(observation->observed_bytes),
        (false) ? 1 : 0,
        (false) ? 1 : 0,
        (false) ? 1 : 0
    );

    if (operation ==
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT &&
        observation->executed) {

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_COMMITMENT_OBSERVATION: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "commitment_state_observed=%d, "
            "commitment_function_invoked=%d, "
            "active_epoch_before_valid=%d, "
            "active_epoch_after_valid=%d, "
            "candidate_initialized_before=%d, "
            "candidate_initialized_after=%d, "
            "candidate_commit_postcondition_satisfied=%d, "
            "commitment_target_epoch=%" PRIu64 ", "
            "active_epoch_before=%" PRIu64 ", "
            "active_epoch_after=%" PRIu64 "",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (observation->commitment_state_observed) ? 1 : 0,
            (observation->commitment_function_invoked) ? 1 : 0,
            (observation->active_epoch_before_valid) ? 1 : 0,
            (observation->active_epoch_after_valid) ? 1 : 0,
            (observation->candidate_initialized_before) ? 1 : 0,
            (observation->candidate_initialized_after) ? 1 : 0,
            (observation->candidate_commit_postcondition_satisfied) ? 1 : 0,
            (uint64_t)(observation->commitment_target_epoch),
            (uint64_t)(observation->active_epoch_before),
            (uint64_t)(observation->active_epoch_after)
        );
    }

    if (iv_g_recovery_auth_is_rollback_operation(operation) &&
        observation->executed) {

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_ROLLBACK_OBSERVATION: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "rollback_function_invoked=%d, "
            "rollback_function_returned=%d, "
            "rollback_state_observed=%d, "
            "rollback_context_initialized_before=%d, "
            "rollback_candidate_initialized_before=%d, "
            "rollback_context_initialized_after=%d, "
            "rollback_candidate_initialized_after=%d, "
            "rollback_postcondition_satisfied=%d",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (observation->rollback_function_invoked) ? 1 : 0,
            (observation->rollback_function_returned) ? 1 : 0,
            (observation->rollback_state_observed) ? 1 : 0,
            (observation->rollback_context_initialized_before) ? 1 : 0,
            (observation->rollback_candidate_initialized_before) ? 1 : 0,
            (observation->rollback_context_initialized_after) ? 1 : 0,
            (observation->rollback_candidate_initialized_after) ? 1 : 0,
            (observation->rollback_postcondition_satisfied) ? 1 : 0
        );
    }
}



static void iv_g_recovery_telemetry_publish_auth(
    const iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_AUTH_COVERAGE: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "invocation_coverage_complete=%d, "
        "recovery_invocations=%" PRIu64 ", "
        "coverage_complete_invocations=%" PRIu64 ", "
        "coverage_incomplete_invocations=%" PRIu64 ", "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (record->auth_coverage_complete) ? 1 : 0,
        (uint64_t)(record->cumulative_auth.recovery_invocations),
        (uint64_t)(record->cumulative_auth.coverage_complete_invocations),
        (uint64_t)(record->cumulative_auth.coverage_incomplete_invocations),
        (record->cumulative_auth.counter_overflow) ? 1 : 0
    );

    const bool cumulative_coverage_complete =
        !record->cumulative_auth.counter_overflow &&
        record->cumulative_auth.coverage_incomplete_invocations
            == 0ULL &&
        record->cumulative_auth.recovery_invocations ==
            record->accounting.invocations &&
        record->accounting.invocations != UINT64_MAX;

    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_AUTH_OPERATION_COUNT;
         ++index) {

        const iv_g_recovery_auth_operation_id_t operation =
            (iv_g_recovery_auth_operation_id_t)index;

        iv_g_recovery_telemetry_publish_operation(
            record,
            operation
        );

        const char *operation_name =
            iv_g_recovery_auth_operation_name(operation);

        const iv_g_recovery_auth_totals_t *totals =
            &record->cumulative_auth.operations[index];

        const bool duration_complete =
            cumulative_coverage_complete &&
            !totals->counter_overflow &&
            !totals->duration_overflow &&
            totals->invalid_duration_count == 0ULL &&
            totals->valid_duration_count ==
                totals->executed_count;

        const bool cycles_complete =
            cumulative_coverage_complete &&
            !totals->counter_overflow &&
            !totals->cycle_overflow &&
            totals->invalid_cycle_count == 0ULL &&
            totals->valid_cycle_count ==
                totals->expected_cycle_count;

        const bool bytes_complete =
            cumulative_coverage_complete &&
            !totals->counter_overflow &&
            !totals->byte_overflow &&
            totals->invalid_byte_count == 0ULL &&
            totals->valid_byte_count ==
                totals->expected_byte_count;

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_CUMULATIVE: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "field_group=%d, "
            "executed_count=%" PRIu64 ", "
            "not_executed_count=%" PRIu64 ", "
            "completed_count=%" PRIu64 ", "
            "incomplete_count=%" PRIu64 ", "
            "successful_count=%" PRIu64 ", "
            "failed_count=%" PRIu64 ", "
            "valid_duration_count=%" PRIu64 ", "
            "invalid_duration_count=%" PRIu64 "",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (int)(1),
            (uint64_t)(totals->executed_count),
            (uint64_t)(totals->not_executed_count),
            (uint64_t)(totals->completed_count),
            (uint64_t)(totals->incomplete_count),
            (uint64_t)(totals->successful_count),
            (uint64_t)(totals->failed_count),
            (uint64_t)(totals->valid_duration_count),
            (uint64_t)(totals->invalid_duration_count)
        );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_CUMULATIVE: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "field_group=%d, "
            "observed_duration_us=%" PRIu64 ", "
            "expected_cycle_count=%" PRIu64 ", "
            "disabled_cycle_count=%" PRIu64 ", "
            "valid_cycle_count=%" PRIu64 ", "
            "invalid_cycle_count=%" PRIu64 ", "
            "observed_cycles=%" PRIu64 ", "
            "expected_byte_count=%" PRIu64 ", "
            "valid_byte_count=%" PRIu64 "",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (int)(2),
            (uint64_t)(totals->observed_duration_us),
            (uint64_t)(totals->expected_cycle_count),
            (uint64_t)(totals->disabled_cycle_count),
            (uint64_t)(totals->valid_cycle_count),
            (uint64_t)(totals->invalid_cycle_count),
            (uint64_t)(totals->observed_cycles),
            (uint64_t)(totals->expected_byte_count),
            (uint64_t)(totals->valid_byte_count)
        );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_CUMULATIVE: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "field_group=%d, "
            "invalid_byte_count=%" PRIu64 ", "
            "observed_frame_payload_bytes=%" PRIu64 ", "
            "acceptance_evaluated_count=%" PRIu64 ", "
            "accepted_count=%" PRIu64 ", "
            "rejected_count=%" PRIu64 ", "
            "acceptance_unavailable_count=%" PRIu64 ", "
            "commitment_function_count=%" PRIu64 ", "
            "commitment_postcondition_valid_count=%" PRIu64 "",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (int)(3),
            (uint64_t)(totals->invalid_byte_count),
            (uint64_t)(totals->observed_frame_payload_bytes),
            (uint64_t)(totals->acceptance_evaluated_count),
            (uint64_t)(totals->accepted_count),
            (uint64_t)(totals->rejected_count),
            (uint64_t)(totals->acceptance_unavailable_count),
            (uint64_t)(totals->commitment_function_count),
            (uint64_t)(totals->commitment_postcondition_valid_count)
        );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_CUMULATIVE: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "field_group=%d, "
            "commitment_postcondition_failed_count=%" PRIu64 ", "
            "commitment_state_unavailable_count=%" PRIu64 ", "
            "rollback_function_count=%" PRIu64 ", "
            "rollback_returned_count=%" PRIu64 ", "
            "rollback_postcondition_valid_count=%" PRIu64 ", "
            "rollback_postcondition_failed_count=%" PRIu64 ", "
            "rollback_state_unavailable_count=%" PRIu64 ", "
            "counter_overflow=%d",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (int)(4),
            (uint64_t)(totals->commitment_postcondition_failed_count),
            (uint64_t)(totals->commitment_state_unavailable_count),
            (uint64_t)(totals->rollback_function_count),
            (uint64_t)(totals->rollback_returned_count),
            (uint64_t)(totals->rollback_postcondition_valid_count),
            (uint64_t)(totals->rollback_postcondition_failed_count),
            (uint64_t)(totals->rollback_state_unavailable_count),
            (totals->counter_overflow) ? 1 : 0
        );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_CUMULATIVE: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "field_group=%d, "
            "duration_overflow=%d, "
            "cycle_overflow=%d, "
            "byte_overflow=%d",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (int)(5),
            (totals->duration_overflow) ? 1 : 0,
            (totals->cycle_overflow) ? 1 : 0,
            (totals->byte_overflow) ? 1 : 0
        );

        ESP_LOGI(
            TAG,
            "IV_G_RECOVERY_AUTH_COMPLETENESS: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "recovery_invocation_id=%" PRIu64 ", "
            "operation=%s, "
            "duration_complete=%d, "
            "cycles_complete=%d, "
            "bytes_complete=%d, "
            "cycle_measurement_applicable=%d, "
            "byte_measurement_applicable=%d, "
            "exclusive_cpu_cycles=%d, "
            "isolated_energy_measured=%d",
            CONFIG_DEVICE_ID,
            (uint64_t)(record->boot_counter),
            (uint64_t)(record->recovery_invocation_id),
            operation_name,
            (duration_complete) ? 1 : 0,
            (cycles_complete) ? 1 : 0,
            (bytes_complete) ? 1 : 0,
            (totals->expected_cycle_count != 0ULL) ? 1 : 0,
            (iv_g_recovery_auth_is_network_operation(operation)) ? 1 : 0,
            (false) ? 1 : 0,
            (false) ? 1 : 0
        );
    }
}



static void iv_g_copy_partial_rekey_observation(
    iv_g_operation_observation_t *output);

static void iv_g_recovery_telemetry_publish_energy(
    const iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    iv_g_operation_measurement_publish_correlated(
        &record->recovery_observation,
        "RECOVERY_OBSERVATION_EXCHANGE",
        record->recovery_observation_result,
        record->boot_counter,
        0ULL,
        record->recovery_invocation_id
    );

    iv_g_operation_measurement_publish_correlated(
        &record->synchronization_exchange,
        "RECOVERY_SYNCHRONIZATION_EXCHANGE",
        record->synchronization_exchange_result,
        record->boot_counter,
        0ULL,
        record->recovery_invocation_id
    );

    iv_g_operation_measurement_publish_correlated(
        &record->candidate_initialization,
        "RECOVERY_CANDIDATE_INITIALIZATION",
        record->candidate_initialization_result,
        record->boot_counter,
        0ULL,
        record->recovery_invocation_id
    );

    iv_g_operation_measurement_publish_correlated(
        &record->bounded_execution,
        "BOUNDED_RECOVERY_EXECUTION",
        record->bounded_execution_result,
        record->boot_counter,
        0ULL,
        record->recovery_invocation_id
    );

    if (record->partial_rekey_invoked) {
        iv_g_operation_measurement_publish_correlated(
            &record->partial_rekey_observation,
            "PARTIAL_REKEY",
            record->partial_rekey_result,
            record->boot_counter,
            0ULL,
            record->recovery_invocation_id
        );
    }
}



/*
 * Consumer-only publication.
 *
 * No live recovery state is modified.
 * No cryptographic operation is repeated.
 */
static void iv_g_recovery_telemetry_publish_record(
    const iv_g_recovery_telemetry_t *record)
{
    if (record == NULL) {
        return;
    }

    const int64_t publication_started_at_us =
        esp_timer_get_time();

    iv_g_recovery_telemetry_publish_execution(record);

    iv_g_recovery_telemetry_publish_work(record);

    iv_g_recovery_telemetry_publish_auth(record);

    iv_g_recovery_telemetry_publish_energy(record);

    const int64_t publication_ended_at_us =
        esp_timer_get_time();

    const int64_t queue_delay_us =
        record->queued_at_us > 0 &&
        publication_started_at_us >= record->queued_at_us
            ? publication_started_at_us -
                record->queued_at_us
            : -1;

    const int64_t publication_duration_us =
        publication_started_at_us > 0 &&
        publication_ended_at_us >= publication_started_at_us
            ? publication_ended_at_us -
                publication_started_at_us
            : -1;

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_DEFERRED_PUBLICATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "recovery_invocation_id=%" PRIu64 ", "
        "queued_at_us=%" PRId64 ", "
        "publication_started_at_us=%" PRId64 ", "
        "publication_ended_at_us=%" PRId64 ", "
        "queue_delay_us=%" PRId64 ", "
        "publication_duration_us=%" PRId64 ", "
        "submitted_count=%" PRIu64 ", "
        "dropped_count=%" PRIu64 ", "
        "counter_overflow=%d",
        CONFIG_DEVICE_ID,
        (uint64_t)(record->boot_counter),
        (uint64_t)(record->recovery_invocation_id),
        (int64_t)(record->queued_at_us),
        (int64_t)(publication_started_at_us),
        (int64_t)(publication_ended_at_us),
        (int64_t)(queue_delay_us),
        (int64_t)(publication_duration_us),
        (uint64_t)(record->queue_submitted_count),
        (uint64_t)(record->queue_dropped_count),
        (record->queue_counter_overflow) ? 1 : 0
    );
}

static void iv_g_key_telemetry_task(void *argument)
{
    (void)argument;

    iv_g_key_update_telemetry_t record = {0};

    uint64_t recovery_published_count = 0ULL;

    bool recovery_publication_counter_overflow = false;

    uint64_t recovery_last_reported_dropped_count = 0ULL;

    bool recovery_last_reported_overflow = false;

    int64_t recovery_last_diagnostic_us =
        esp_timer_get_time();

    uint64_t published_count = 0ULL;

    bool key_finalization_published = false;

    uint64_t last_reported_dropped_count = 0ULL;

    int64_t last_diagnostic_us =
        esp_timer_get_time();

    TickType_t idle_delay =
        pdMS_TO_TICKS(
            IV_G_SHARED_TELEMETRY_IDLE_DELAY_MS
        );

    if (idle_delay == 0) {
        idle_delay = 1;
    }

    for (;;) {

        bool telemetry_processed = false;

        /*
         * Service at most one key-update record
         * during each consumer iteration.
         */
        if (
            iv_g_key_telemetry_queue != NULL &&
            xQueueReceive(
                iv_g_key_telemetry_queue,
                &record,
                0
            ) == pdPASS
        ) {

            iv_g_key_telemetry_publish_record(
                &record
            );

            if (published_count < UINT64_MAX) {
                ++published_count;
            }

            telemetry_processed = true;
        }

        /*
         * Service at most one recovery record
         * during the same consumer iteration.
         *
         * The large recovery record is stored in
         * the static consumer-owned workspace.
         */
        if (
            iv_g_recovery_telemetry_queue != NULL &&
            xQueueReceive(
                iv_g_recovery_telemetry_queue,
                &iv_g_recovery_telemetry_consumer,
                0
            ) == pdPASS
        ) {

            iv_g_recovery_telemetry_publish_record(
                &iv_g_recovery_telemetry_consumer
            );

            if (recovery_published_count < UINT64_MAX) {

                ++recovery_published_count;

            } else {

                recovery_publication_counter_overflow =
                    true;
            }

            telemetry_processed = true;
        }

        uint64_t submitted_count = 0ULL;

        uint64_t dropped_count = 0ULL;

        iv_g_key_telemetry_read_counters(
            &submitted_count,
            &dropped_count
        );

        /*
         * Finalization is emitted only after:
         * 1. The producer has stopped submitting records.
         * 2. The key queue is empty.
         * 3. Every accepted record has been published.
         *
         * Recovery telemetry continues to be serviced.
         */
        if (!key_finalization_published) {

            iv_g_key_telemetry_finalization_t finalization = {0};

            if (iv_g_key_telemetry_read_finalization(
                    &finalization)) {

                /*
                 * The producer has stopped. Refresh the
                 * counters after observing its final request.
                 */
                iv_g_key_telemetry_read_counters(
                    &submitted_count,
                    &dropped_count
                );

                const unsigned int pending_records =
                    iv_g_key_telemetry_queue != NULL
                        ? (unsigned int)uxQueueMessagesWaiting(
                            iv_g_key_telemetry_queue)
                        : 0U;

                if (
                    pending_records == 0U &&
                    published_count == submitted_count
                ) {

                    const bool counter_saturated =
                        finalization.attempt_count == UINT64_MAX ||
                        finalization.commit_count == UINT64_MAX ||
                        finalization.failure_count == UINT64_MAX ||
                        submitted_count == UINT64_MAX ||
                        dropped_count == UINT64_MAX ||
                        published_count == UINT64_MAX;

#if IV_G_CONTROLLED_ENERGY_ENABLED
                    ESP_LOGI(
                        TAG,
                        "IV_G_CONTROLLED_RESULT_IDENTITY: "
                        "record_type=IV_G_KEY_EXECUTION_FINALIZATION, "
                        "device_id=%s, "
                        "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                        "controlled_initial_energy_percent=%u, "
                        "controlled_energy_mode=dynamic, "
                        "controlled_energy_schedule=90:50:20, "
                        "controlled_energy_stage_duration_s=300, "
                        "controlled_energy_total_duration_s=900, "
#else
                        "controlled_energy_percent=%u, "
#endif
                        "energy_input_source=controlled, "
                        "physical_energy_measurement_valid=0",
                        CONFIG_DEVICE_ID,
                        (uint64_t)(finalization.boot_counter),
                        (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
                    );
#endif

                    ESP_LOGI(
                        TAG,
                        "IV_G_KEY_EXECUTION_FINALIZATION: "
                        "device_id=%s, "
                        "boot_counter=%" PRIu64 ", "
                        "energy_run_id=%" PRIu64 ", "
                        "attempt_count=%" PRIu64 ", "
                        "commit_count=%" PRIu64 ", "
                        "failure_count=%" PRIu64 ", "
                        "submitted_count=%" PRIu64 ", "
                        "published_count=%" PRIu64 ", "
                        "dropped_count=%" PRIu64 ", "
                        "pending_records=%u, "
                        "queue_available=%d, "
                        "queue_drained=1, "
                        "counter_saturated=%d",
                        CONFIG_DEVICE_ID,
                        finalization.boot_counter,
                        finalization.energy_run_id,
                        finalization.attempt_count,
                        finalization.commit_count,
                        finalization.failure_count,
                        submitted_count,
                        published_count,
                        dropped_count,
                        pending_records,
                        iv_g_key_telemetry_queue != NULL ? 1 : 0,
                        counter_saturated ? 1 : 0
                    );

                    key_finalization_published = true;
                }
            }
        }

        const int64_t now_us =
            esp_timer_get_time();

        /*
         * Report losses even if no subsequent record
         * is successfully submitted.
         *
         * Counter and queue-depth snapshots are
         * diagnostic observations, not an atomic
         * transaction across the producer and consumer.
         */
        if (
            dropped_count !=
                last_reported_dropped_count ||

            now_us - last_diagnostic_us >=
                IV_G_KEY_TELEMETRY_DIAGNOSTIC_PERIOD_US
        ) {

            ESP_LOGI(
                TAG,
                "IV_G_KEY_TELEMETRY_QUEUE_STATUS: "
                "device_id=%s, "
                "boot_counter=%" PRIu64 ", "
                "observed_at_us=%" PRId64 ", "
                "submitted_count=%" PRIu64 ", "
                "published_count=%" PRIu64 ", "
                "dropped_count=%" PRIu64 ", "
                "pending_records=%u, "
                "queue_capacity=%u, "
                "record_bytes=%u, "
                "counter_snapshot_atomic_with_queue=0",
                CONFIG_DEVICE_ID,
                boot_counter,
                now_us,
                submitted_count,
                published_count,
                dropped_count,
                iv_g_key_telemetry_queue != NULL
                    ? (unsigned int)uxQueueMessagesWaiting(
                        iv_g_key_telemetry_queue
                    )
                    : 0U,
                (unsigned int)
                    IV_G_KEY_TELEMETRY_QUEUE_LENGTH,
                (unsigned int)
                    sizeof(iv_g_key_update_telemetry_t)
            );

            last_diagnostic_us = now_us;

            last_reported_dropped_count =
                dropped_count;
        }

        /*
         * Recovery telemetry diagnostics are independent
         * of forward-key-update telemetry diagnostics.
         */
        uint64_t recovery_submitted_count = 0ULL;

        uint64_t recovery_dropped_count = 0ULL;

        bool recovery_queue_counter_overflow = false;

        iv_g_recovery_telemetry_read_counters(
            &recovery_submitted_count,
            &recovery_dropped_count,
            &recovery_queue_counter_overflow
        );

        const bool recovery_counter_overflow =
            recovery_queue_counter_overflow ||
            recovery_publication_counter_overflow;

        const int64_t recovery_now_us =
            esp_timer_get_time();

        if (
            recovery_dropped_count !=
                recovery_last_reported_dropped_count ||

            recovery_counter_overflow !=
                recovery_last_reported_overflow ||

            recovery_now_us -
                recovery_last_diagnostic_us >=
                    IV_G_RECOVERY_TELEMETRY_DIAGNOSTIC_PERIOD_US
        ) {

            ESP_LOGI(
                TAG,
                "IV_G_RECOVERY_TELEMETRY_QUEUE_STATUS: "
                "device_id=%s, "
                "boot_counter=%" PRIu64 ", "
                "observed_at_us=%" PRId64 ", "
                "queue_available=%d, "
                "submitted_count=%" PRIu64 ", "
                "published_count=%" PRIu64 ", "
                "dropped_count=%" PRIu64 ", "
                "pending_records=%u, "
                "queue_capacity=%u, "
                "record_bytes=%u, "
                "counter_overflow=%d, "
                "counter_snapshot_atomic_with_queue=0",
                CONFIG_DEVICE_ID,
                boot_counter,
                recovery_now_us,
                iv_g_recovery_telemetry_queue != NULL
                    ? 1 : 0,
                recovery_submitted_count,
                recovery_published_count,
                recovery_dropped_count,
                iv_g_recovery_telemetry_queue != NULL
                    ? (unsigned int)uxQueueMessagesWaiting(
                        iv_g_recovery_telemetry_queue
                    )
                    : 0U,
                (unsigned int)
                    IV_G_RECOVERY_TELEMETRY_QUEUE_LENGTH,
                (unsigned int)
                    sizeof(iv_g_recovery_telemetry_t),
                recovery_counter_overflow ? 1 : 0
            );

            recovery_last_diagnostic_us =
                recovery_now_us;

            recovery_last_reported_dropped_count =
                recovery_dropped_count;

            recovery_last_reported_overflow =
                recovery_counter_overflow;
        }

        /*
         * Avoid busy polling when both queues are empty.
         *
         * Yield for one tick after a productive iteration
         * to permit lower-priority work to execute.
         */
        if (!telemetry_processed) {

            vTaskDelay(idle_delay);

        } else {

            vTaskDelay(1);
        }
    }
}

static int iv_g_key_telemetry_start(void)
{
    const bool key_queue_available =
        iv_g_key_telemetry_queue_initialize() == 0;

    if (!key_queue_available) {

        ESP_LOGE(
            TAG,
            "Could not allocate deferred key telemetry queue"
        );
    }

    const bool recovery_queue_available =
        iv_g_recovery_telemetry_queue_initialize() == 0;

    if (!recovery_queue_available) {

        ESP_LOGE(
            TAG,
            "Could not allocate deferred recovery telemetry queue"
        );
    }

    /*
     * Preserve whichever telemetry category remains
     * available following queue allocation.
     */
    if (!key_queue_available &&
        !recovery_queue_available) {

        return -1;
    }

    const BaseType_t telemetry_core = 0;

    const BaseType_t task_result =
        xTaskCreatePinnedToCore(
            iv_g_key_telemetry_task,
            "key_telemetry",
            IV_G_KEY_TELEMETRY_STACK_BYTES,
            NULL,
            IV_G_KEY_TELEMETRY_TASK_PRIORITY,
            NULL,
            telemetry_core
        );

    if (task_result != pdPASS) {

        if (iv_g_key_telemetry_queue != NULL) {

            vQueueDelete(
                iv_g_key_telemetry_queue
            );

            iv_g_key_telemetry_queue = NULL;
        }

        iv_g_recovery_telemetry_queue_destroy();

        ESP_LOGE(
            TAG,
            "Could not create shared deferred telemetry task"
        );

        return -1;
    }

    ESP_LOGI(
        TAG,
        "IV_G_RECOVERY_TELEMETRY_CONFIGURATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "shared_consumer=1, "
        "key_queue_available=%d, "
        "recovery_queue_available=%d, "
        "core=%d, "
        "priority=%u, "
        "stack_bytes=%u, "
        "queue_capacity=%u, "
        "record_bytes=%u, "
        "static_workspace_bytes=%u, "
        "idle_poll_delay_ms=%u, "
        "submission_wait_ticks=0",
        CONFIG_DEVICE_ID,
        boot_counter,
        key_queue_available ? 1 : 0,
        recovery_queue_available ? 1 : 0,
        (int)telemetry_core,
        (unsigned int)
            IV_G_KEY_TELEMETRY_TASK_PRIORITY,
        (unsigned int)
            IV_G_KEY_TELEMETRY_STACK_BYTES,
        (unsigned int)
            IV_G_RECOVERY_TELEMETRY_QUEUE_LENGTH,
        (unsigned int)
            sizeof(iv_g_recovery_telemetry_t),
        (unsigned int)(
            sizeof(iv_g_recovery_telemetry_producer) +
            sizeof(iv_g_recovery_telemetry_consumer)
        ),
        (unsigned int)
            IV_G_SHARED_TELEMETRY_IDLE_DELAY_MS
    );

    ESP_LOGI(
        TAG,
        "IV_G_KEY_TELEMETRY_CONFIGURATION: "
        "device_id=%s, "
        "boot_counter=%" PRIu64 ", "
        "core=%d, "
        "priority=%u, "
        "stack_bytes=%u, "
        "queue_capacity=%u, "
        "record_bytes=%u, "
        "submission_wait_ticks=0",
        CONFIG_DEVICE_ID,
        boot_counter,
        (int)telemetry_core,
        (unsigned int)
            IV_G_KEY_TELEMETRY_TASK_PRIORITY,
        (unsigned int)
            IV_G_KEY_TELEMETRY_STACK_BYTES,
        (unsigned int)
            IV_G_KEY_TELEMETRY_QUEUE_LENGTH,
        (unsigned int)
            sizeof(iv_g_key_update_telemetry_t)
    );

    return 0;
}


static int iv_a_recovery_replay_callback(
    void *opaque_context,
    uint64_t epoch)
{
    iv_a_recovery_callback_context_t *context =
        (iv_a_recovery_callback_context_t *)opaque_context;

    /*
     * The measured interface preserves the original
     * NULL and uninitialized candidate rejection.
     */
    iv_a_recovery_candidate_context_t *candidate =
        context != NULL
            ? &context->candidate
            : NULL;

    /*
     * Execute exactly one deterministic reconstruction.
     * Historical authenticated whitening is preserved.
     */
    const int replay_result =
        iv_a_recovery_candidate_replay_epoch_measured(
            candidate,
            epoch,
            &iv_g_recovery_epoch_workspace
        );

    /*
     * Retain executed work even when replay fails.
     *
     * Aggregation is outside the individual replay
     * measurement boundary.
     */
    iv_g_recovery_component_aggregate_add(
        &iv_g_recovery_invocation_components,
        &iv_g_recovery_epoch_workspace
    );

    return replay_result;
}

static int iv_a_recovery_probe_verify_callback(
    void *opaque_context,
    uint64_t target_epoch)
{
    iv_a_recovery_callback_context_t *context =
        (iv_a_recovery_callback_context_t *)opaque_context;

    static const uint8_t probe_magic[4] = {
        'I', 'V', 'R', 'P'
    };

    uint8_t plaintext[21] = {0};
    uint8_t packet[IV_A_PACKET_HEADER_SIZE +
                   IV_A_PACKET_MAX_PAYLOAD +
                   IV_A_AEAD_TAG_SIZE] = {0};
    uint8_t envelope[IV_A_IVRP_ENVELOPE_MAX_SIZE] = {0};
    uint8_t ack[
        (IV_A_ACK_MAX_SIZE > IV_A_SYNC_RESPONSE_MAX_SIZE)
            ? IV_A_ACK_MAX_SIZE
            : IV_A_SYNC_RESPONSE_MAX_SIZE
    ] = {0};

    iv_a_sync_response_t fallback_response;
    iv_a_packet_context_t packet_context;
    size_t packet_length = 0U;
    size_t envelope_length = 0U;
    size_t ack_length = 0U;
    size_t device_id_length;
    uint64_t sequence = 0U;
    uint8_t ack_status = IV_A_ACK_STATUS_REJECTED;
    int result = -1;

    memset(&packet_context, 0, sizeof(packet_context));
    memset(&fallback_response, 0, sizeof(fallback_response));

    if (context == NULL ||
        context->sync_context == NULL ||
        !context->candidate.initialized ||
        !context->candidate.candidate.initialized ||
        context->candidate.candidate.epoch != target_epoch ||
        sock_fd < 0) {
        goto cleanup;
    }

    device_id_length = strlen(context->candidate.device_id);

    if (device_id_length == 0U ||
        device_id_length > sizeof(packet_context.device_id)) {
        goto cleanup;
    }

    if (reserve_next_tx_sequence(&sequence) != 0) {
        ESP_LOGE(TAG, "Could not reserve recovery-probe sequence");
        goto cleanup;
    }

    memcpy(plaintext, probe_magic, sizeof(probe_magic));
    plaintext[4] = 1U;
    esp_fill_random(&plaintext[5], 16U);

    memcpy(packet_context.device_id,
           context->candidate.device_id,
           device_id_length);
    packet_context.device_id_len = (uint8_t)device_id_length;

    memcpy(packet_context.t_sess,
           context->candidate.t_sess,
           sizeof(packet_context.t_sess));

    packet_context.epoch = target_epoch;
    packet_context.sequence = sequence;
    packet_context.direction = 0U;
    memcpy(packet_context.state_digest,
           context->candidate.candidate.state_digest, 32U);

    /*
     * Measure actual candidate-state AEAD protection,
     * including the nonce derivation performed by
     * iv_a_secure_packet_encrypt().
     *
     * Persistent sequence reservation and random
     * challenge generation remain outside this
     * individual cryptographic boundary.
     */
    iv_g_recovery_auth_stamp_t
        probe_encryption_stamp = {0};

    iv_g_recovery_auth_begin(
        &probe_encryption_stamp,
        IV_G_REC_AUTH_PROBE_ENCRYPTION,
        true
    );

    const int probe_encryption_result =
        iv_a_secure_packet_encrypt(
            context->candidate.candidate.epoch_keys.k_aead,
            context->candidate.candidate.epoch_keys.k_enc_nonce,
            &packet_context,
            plaintext,
            sizeof(plaintext),
            packet,
            sizeof(packet),
            &packet_length
        );

    const bool probe_encryption_succeeded =
        probe_encryption_result == 0 &&
        packet_length != 0U;

    iv_g_recovery_auth_end(
        &probe_encryption_stamp,
        IV_G_REC_AUTH_PROBE_ENCRYPTION,
        probe_encryption_result,
        probe_encryption_succeeded,
        true
    );

    if (!probe_encryption_succeeded) {
        ESP_LOGE(TAG, "Could not encrypt candidate recovery probe");
        goto cleanup;
    }

    /*
     * Measure authenticated IVRP envelope generation
     * independently of candidate AEAD encryption.
     *
     * This boundary includes envelope construction
     * and its authentication computation.
     */
    iv_g_recovery_auth_stamp_t
        envelope_generation_stamp = {0};

    iv_g_recovery_auth_begin(
        &envelope_generation_stamp,
        IV_G_REC_AUTH_ENVELOPE_GENERATION,
        true
    );

    const int envelope_generation_result =
        iv_a_build_ivrp_envelope(
            context->sync_context,
            context->candidate.device_id,
            target_epoch,
            sequence,
            packet,
            packet_length,
            envelope,
            sizeof(envelope),
            &envelope_length
        );

    const bool envelope_generation_succeeded =
        envelope_generation_result == 0 &&
        envelope_length != 0U;

    iv_g_recovery_auth_end(
        &envelope_generation_stamp,
        IV_G_REC_AUTH_ENVELOPE_GENERATION,
        envelope_generation_result,
        envelope_generation_succeeded,
        true
    );

    if (!envelope_generation_succeeded) {
        ESP_LOGE(TAG, "Could not authenticate candidate recovery envelope");
        goto cleanup;
    }

    /*
     * Measure authenticated recovery-proof transmission.
     *
     * This is a socket-level operation boundary.
     * It does not represent exclusive radio airtime
     * or cryptographic processor execution.
     */
    iv_g_recovery_auth_stamp_t
        proof_transmission_stamp = {0};

    iv_g_recovery_auth_begin(
        &proof_transmission_stamp,
        IV_G_REC_AUTH_PROOF_TRANSMISSION,
        false
    );

    const int proof_transmission_result =
        send_binary_frame(
            envelope,
            envelope_length
        );

    iv_g_recovery_auth_end(
        &proof_transmission_stamp,
        IV_G_REC_AUTH_PROOF_TRANSMISSION,
        proof_transmission_result,
        proof_transmission_result == 0,
        false
    );

    /*
     * Record the full frame payload only when the
     * socket transmission helper reports success.
     *
     * Partial transmission on failure is unknown.
     */
    iv_g_recovery_auth_record_frame_bytes(
        IV_G_REC_AUTH_PROOF_TRANSMISSION,
        envelope_length,
        proof_transmission_result == 0
    );

    if (proof_transmission_result != 0) {
        ESP_LOGE(TAG, "Could not transmit authenticated recovery envelope");
        goto cleanup;
    }

    /*
     * Measure reception of the candidate ACK or
     * authenticated IVSS fallback response.
     *
     * This interval may include server processing,
     * network propagation, socket waiting and
     * operating-system scheduling.
     *
     * Processor-counter measurement is deliberately
     * disabled for this network-dependent operation.
     */
    iv_g_recovery_auth_stamp_t
        response_reception_stamp = {0};

    iv_g_recovery_auth_begin(
        &response_reception_stamp,
        IV_G_REC_AUTH_RESPONSE_RECEPTION,
        false
    );

    const int response_reception_result =
        receive_binary_frame(
            ack,
            sizeof(ack),
            &ack_length
        );

    iv_g_recovery_auth_end(
        &response_reception_stamp,
        IV_G_REC_AUTH_RESPONSE_RECEPTION,
        response_reception_result,
        response_reception_result == 0,
        false
    );

    /*
     * Successful frame reception does not establish
     * authenticity. Authentication is performed by
     * the original IVSS or candidate ACK verifier.
     *
     * Received bytes are counted even when subsequent
     * cryptographic verification rejects the frame.
     */
    iv_g_recovery_auth_record_frame_bytes(
        IV_G_REC_AUTH_RESPONSE_RECEPTION,
        ack_length,
        response_reception_result == 0 &&
            ack_length <= sizeof(ack)
    );

    if (response_reception_result != 0) {
        ESP_LOGE(TAG, "Could not receive candidate recovery ACK");
        goto cleanup;
    }

    /*
     * The server may return an IVSS fallback only when it could not
     * authenticate the candidate-state IVRP packet. Never interpret
     * an arbitrary frame as authorization: verify it with the original
     * IVSR K_sync and the exact original request context.
     */
    if (ack_length >= 4U &&
        memcmp(ack, "IVSS", 4U) == 0) {

        /*
         * Measure cryptographic verification of the
         * fallback IVSS response independently of
         * socket reception and policy authorization.
         *
         * The original K_sync and exact IVSR request
         * context remain mandatory.
         */
        iv_g_recovery_auth_stamp_t
            fallback_verification_stamp = {0};

        iv_g_recovery_auth_begin(
            &fallback_verification_stamp,
            IV_G_REC_AUTH_FALLBACK_VERIFICATION,
            true
        );

        const int fallback_verification_result =
            iv_a_sync_response_verify(
                iv_a_operational_state.secrets.k_sync,
                context->sync_context,
                ack,
                ack_length,
                &fallback_response
            );

        iv_g_recovery_auth_end(
            &fallback_verification_stamp,
            IV_G_REC_AUTH_FALLBACK_VERIFICATION,
            fallback_verification_result,
            fallback_verification_result == 0,
            true
        );

        if (fallback_verification_result != 0) {
            ESP_LOGE(TAG,
                     "IVSS fallback authentication failed");
            goto cleanup;
        }

        /*
         * Authentication succeeded, but acceptance
         * remains false unless all subsequent
         * semantic and budget checks succeed.
         */
        iv_g_recovery_auth_record_acceptance(
            IV_G_REC_AUTH_FALLBACK_VERIFICATION,
            false
        );

        if (fallback_response.decision !=
                IV_A_SYNC_PARTIAL_REKEY_REQUIRED ||
            fallback_response.probability_count != 0U ||
            fallback_response.target_epoch != target_epoch ||
            fallback_response.target_epoch <=
                context->sync_context->current_epoch) {
            ESP_LOGE(TAG,
                     "Authenticated IVSS is not a valid partial-rekey decision");
            goto cleanup;
        }

        /*
         * Fallback does not reserve another replay.
         * Apply its authenticated budget before accepting
         * the partial-rekey decision.
         */
        if (iv_a_recovery_apply_authenticated_budget(
                &iv_a_recovery_state,
                fallback_response.control_interval_id,
                fallback_response.recovery_attempts_remaining,
                fallback_response.partial_rekeys_remaining,
                false) != 0) {
            ESP_LOGE(TAG,
                     "Authenticated fallback budget rejected");
            goto cleanup;
        }

        if (iv_a_recovery_authorize_partial_rekey(
                &iv_a_recovery_state,
                fallback_response.control_interval_id) != 0) {
            ESP_LOGE(TAG,
                     "Authenticated fallback partial-rekey "
                     "authorization rejected");
            goto cleanup;
        }

        context->authenticated_partial_rekey = 1U;

        /*
         * The fallback is accepted only after:
         *
         * 1. Successful cryptographic verification.
         * 2. Valid partial-rekey decision semantics.
         * 3. Authenticated budget application.
         * 4. Successful partial-rekey authorization.
         *
         * This does not imply that partial rekey
         * has already executed or succeeded.
         */
        iv_g_recovery_auth_record_acceptance(
            IV_G_REC_AUTH_FALLBACK_VERIFICATION,
            true
        );

        ESP_LOGW(TAG,
                 "Authenticated IVSS fallback requires IV-E partial rekey");

        goto cleanup;
    }

    /*
     * Measure candidate-state ACK authentication.
     *
     * Verification remains bound to the reconstructed
     * candidate AEAD and ACK nonce keys and the
     * original candidate probe packet context.
     */
    iv_g_recovery_auth_stamp_t
        ack_verification_stamp = {0};

    iv_g_recovery_auth_begin(
        &ack_verification_stamp,
        IV_G_REC_AUTH_ACK_VERIFICATION,
        true
    );

    const int ack_verification_result =
        iv_a_ack_verify(
            context->candidate.candidate.epoch_keys.k_ack_aead,
            context->candidate.candidate.epoch_keys.k_ack_nonce,
            &packet_context,
            ack,
            ack_length,
            &ack_status
        );

    iv_g_recovery_auth_end(
        &ack_verification_stamp,
        IV_G_REC_AUTH_ACK_VERIFICATION,
        ack_verification_result,
        ack_verification_result == 0,
        true
    );

    if (ack_verification_result != 0) {
        ESP_LOGE(TAG, "Candidate recovery ACK authentication failed");
        goto cleanup;
    }

    /*
     * An authentic ACK may still carry a rejection
     * status. Record acceptance independently.
     */
    iv_g_recovery_auth_record_acceptance(
        IV_G_REC_AUTH_ACK_VERIFICATION,
        ack_status == IV_A_ACK_STATUS_OK
    );

    if (ack_status != IV_A_ACK_STATUS_OK) {
        ESP_LOGW(TAG,
                 "Server rejected candidate recovery probe: status=%u",
                 (unsigned int)ack_status);
        goto cleanup;
    }

    result = 0;

cleanup:
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(packet, sizeof(packet));
    mbedtls_platform_zeroize(envelope, sizeof(envelope));
    mbedtls_platform_zeroize(ack, sizeof(ack));
    mbedtls_platform_zeroize(&fallback_response,
                             sizeof(fallback_response));
    mbedtls_platform_zeroize(&packet_context, sizeof(packet_context));

    return result;
}

static int iv_a_recovery_commit_callback(
    void *opaque_context,
    uint64_t target_epoch)
{
    iv_a_recovery_callback_context_t *context =
        (iv_a_recovery_callback_context_t *)opaque_context;

    iv_g_recovery_auth_stamp_t
        commitment_stamp = {0};

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT
        ];

    /*
     * Preserve invalid-context rejection.
     * Distinguish rejected callbacks from actual
     * candidate commitment execution.
     */
    if (context == NULL || context->active_state == NULL) {

        iv_g_recovery_auth_begin(
            &commitment_stamp,
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT,
            false
        );

        iv_g_recovery_auth_end(
            &commitment_stamp,
            IV_G_REC_AUTH_CANDIDATE_COMMITMENT,
            -1,
            false,
            false
        );

        observation->commitment_target_epoch =
            target_epoch;

        return -1;
    }

    /*
     * Capture non-secret pre-commit metadata outside
     * the actual commitment measurement boundary.
     */
    const bool active_epoch_before_valid =
        context->active_state->initialized;

    const uint64_t active_epoch_before =
        active_epoch_before_valid
            ? context->active_state->epoch
            : UINT64_MAX;

    const bool candidate_initialized_before =
        context->candidate.initialized &&
        context->candidate.candidate.initialized;

    /*
     * Measure actual candidate commitment:
     *
     * - Candidate validation.
     * - Previous active-state clearing.
     * - Reconstructed state publication.
     * - Temporary candidate-context zeroization.
     *
     * No additional commitment is performed.
     */
    iv_g_recovery_auth_begin(
        &commitment_stamp,
        IV_G_REC_AUTH_CANDIDATE_COMMITMENT,
        true
    );

    const int commitment_result =
        iv_a_recovery_candidate_commit(
            &context->candidate,
            context->active_state,
            target_epoch
        );

    iv_g_recovery_auth_end(
        &commitment_stamp,
        IV_G_REC_AUTH_CANDIDATE_COMMITMENT,
        commitment_result,
        commitment_result == 0,
        true
    );

    /*
     * Record the observed state transition after
     * closing the commitment measurement interval.
     */
    observation->commitment_state_observed = true;

    observation->commitment_function_invoked = true;

    observation->commitment_target_epoch =
        target_epoch;

    observation->active_epoch_before_valid =
        active_epoch_before_valid;

    observation->active_epoch_before =
        active_epoch_before;

    observation->candidate_initialized_before =
        candidate_initialized_before;

    observation->active_epoch_after_valid =
        context->active_state->initialized;

    observation->active_epoch_after =
        observation->active_epoch_after_valid
            ? context->active_state->epoch
            : UINT64_MAX;

    observation->candidate_initialized_after =
        context->candidate.initialized ||
        context->candidate.candidate.initialized;

    /*
     * Diagnostic commitment postcondition.
     *
     * This observes successful state replacement
     * and candidate initialization flags.
     * It does not independently verify every byte
     * of secure memory erasure.
     */
    observation->candidate_commit_postcondition_satisfied =
        commitment_result == 0 &&
        observation->active_epoch_after_valid &&
        observation->active_epoch_after == target_epoch &&
        !observation->candidate_initialized_after;

    /*
     * Preserve original return semantics.
     */
    return commitment_result;
}

/*
 * IV-G(c): Measure actual candidate rollback work.
 *
 * The underlying rollback function is unchanged.
 * No additional rollback or cryptographic state
 * transition is introduced.
 *
 * The operation identifier distinguishes executor
 * rollback from final reconciliation cleanup.
 */
static void iv_g_recovery_candidate_rollback_measured(
    iv_a_recovery_candidate_context_t *candidate,
    iv_g_recovery_auth_operation_id_t operation)
{
    if (candidate == NULL) {
        return;
    }

    /*
     * Preserve the underlying rollback operation even
     * if an unexpected diagnostic identifier is supplied.
     */
    if (operation != IV_G_REC_AUTH_CALLBACK_ROLLBACK &&
        operation != IV_G_REC_AUTH_CLEANUP_ROLLBACK) {

        iv_a_recovery_candidate_rollback(candidate);
        return;
    }

    iv_g_recovery_auth_stamp_t
        rollback_stamp = {0};

    iv_g_recovery_auth_observation_t *observation =
        &iv_g_recovery_auth_observations[operation];

    /*
     * Capture non-secret state flags outside the
     * actual rollback measurement boundary.
     */
    const bool context_initialized_before =
        candidate->initialized;

    const bool candidate_initialized_before =
        candidate->candidate.initialized;

    iv_g_recovery_auth_begin(
        &rollback_stamp,
        operation,
        true
    );

    /*
     * The existing function clears temporary
     * operational state when initialized and
     * securely zeroizes the candidate context.
     */
    iv_a_recovery_candidate_rollback(candidate);

    /*
     * Rollback returns void.
     *
     * Result zero here denotes normal function
     * completion, not a cryptographic return code.
     */
    iv_g_recovery_auth_end(
        &rollback_stamp,
        operation,
        0,
        true,
        true
    );

    observation->rollback_function_invoked = true;

    observation->rollback_function_returned = true;

    observation->rollback_state_observed = true;

    observation->rollback_context_initialized_before =
        context_initialized_before;

    observation->rollback_candidate_initialized_before =
        candidate_initialized_before;

    observation->rollback_context_initialized_after =
        candidate->initialized;

    observation->rollback_candidate_initialized_after =
        candidate->candidate.initialized;

    /*
     * Diagnostic postcondition only.
     *
     * Cleared initialization flags do not constitute
     * independent verification of every erased byte.
     */
    observation->rollback_postcondition_satisfied =
        !observation->rollback_context_initialized_after &&
        !observation->rollback_candidate_initialized_after;
}


static void iv_a_recovery_rollback_callback(void *opaque_context)
{
    iv_a_recovery_callback_context_t *context =
        (iv_a_recovery_callback_context_t *)opaque_context;

    if (context != NULL) {

        /*
         * Measure the actual executor-triggered
         * rollback without changing its invocation
         * condition.
         */
        iv_g_recovery_candidate_rollback_measured(
            &context->candidate,
            IV_G_REC_AUTH_CALLBACK_ROLLBACK
        );

    } else {

        /*
         * Record callback entry without claiming
         * that an actual rollback was performed.
         */
        iv_g_recovery_auth_stamp_t
            rejected_rollback_stamp = {0};

        iv_g_recovery_auth_begin(
            &rejected_rollback_stamp,
            IV_G_REC_AUTH_CALLBACK_ROLLBACK,
            false
        );

        iv_g_recovery_auth_end(
            &rejected_rollback_stamp,
            IV_G_REC_AUTH_CALLBACK_ROLLBACK,
            -1,
            false,
            false
        );
    }
}

/*
 * IV-E implementation is defined later in this file.
 * It is invoked only following an authenticated IVSS
 * PARTIAL_REKEY_REQUIRED decision, either directly or after
 * authenticated IVRP recovery-probe fallback.
 */
int iv_a_perform_live_partial_rekey(void);

/*
 * Active IV-D/IV-E synchronization and recovery orchestration.
 *
 * Used after IV-A session establishment and by the
 * authenticated live recovery data-plane orchestration.
 *
 * Application traffic remains disabled unless authenticated
 * synchronization or recovery succeeds and a fresh runtime
 * configuration has been applied.
 */
static int iv_g_submit_recovery_observation(
    int64_t *observation_deadline_us,
    uint64_t *observed_server_epoch,
    uint8_t observation_nonce[IV_G_RO_NONCE_SIZE]
);

static int perform_iv_a_authenticated_recovery(
    uint64_t minimum_control_interval_id)
{
    /*
     * Identify the complete reconciliation invocation.
     *
     * This is not the authenticated bounded-recovery
     * attempt counter maintained by recovery.c.
     */
    iv_g_recovery_counter_increment(
        &iv_g_recovery_accounting.invocations
    );

    const uint64_t recovery_invocation_id =
        iv_g_recovery_accounting.invocations;

    const uint64_t recovery_initial_epoch =
        iv_a_operational_state.initialized
            ? iv_a_operational_state.epoch
            : UINT64_MAX;

    const int64_t recovery_invocation_start_us =
        esp_timer_get_time();

    iv_g_recovery_path_t recovery_path =
        IV_G_RECOVERY_PATH_UNDETERMINED;

    bool authenticated_sync_response_received = false;

    uint64_t recovery_authorized_interval_id = 0ULL;

    uint64_t recovery_target_epoch = UINT64_MAX;

    bool bounded_execution_invoked = false;

    bool partial_rekey_invoked = false;

    int recovery_partial_rekey_result = -1;

    iv_a_sync_response_t response;
    iv_a_sync_request_context_t sync_context;
    iv_a_recovery_callback_context_t transaction;
    iv_a_recovery_callbacks_t callbacks;
    iv_a_recovery_result_t recovery_result;
    uint32_t authorized_replay_depth = 0U;

    /*
     * IV-G(c): Independent recovery operation observations.
     *
     * Capture each execution boundary immediately.
     * Submit a complete independent snapshot after
     * reconciliation cleanup and final accounting.
     *
     * Measurement publication is performed by the
     * deferred telemetry consumer.
     *
     * Unexecuted operations remain uncaptured.
     */
    iv_g_operation_measurement_t
        recovery_measurement = {0};

    iv_g_operation_observation_t
        recovery_observation_measurement = {0};

    iv_g_operation_observation_t
        synchronization_exchange_measurement = {0};

    iv_g_operation_observation_t
        recovery_candidate_measurement = {0};

    iv_g_operation_observation_t
        bounded_recovery_measurement = {0};

    int recovery_observation_result = -1;

    int synchronization_exchange_result = -1;

    int recovery_candidate_result = -1;

    int bounded_recovery_result = -1;

    iv_g_recovery_work_measurement_t
        recovery_work = {0};

    /*
     * Reset invocation-local diagnostic state.
     *
     * Rejected authorization, already-synchronized
     * paths and direct partial rekey must not inherit
     * reconstruction observations from earlier calls.
     */
    iv_g_recovery_component_aggregate_initialize(
        &iv_g_recovery_invocation_components
    );

    /*
     * Authentication observations belong exclusively
     * to the current reconciliation invocation.
     */
    iv_g_recovery_auth_reset();


    memset(
        &iv_g_recovery_epoch_workspace,
        0,
        sizeof(iv_g_recovery_epoch_workspace)
    );


    int64_t observation_deadline_us = 0;
    uint64_t observed_server_epoch = UINT64_MAX;

    uint8_t observation_nonce[
        IV_G_RO_NONCE_SIZE
    ] = {0};

    int result = -1;

    /*
     * Application communication remains blocked until
     * authenticated reconciliation completes.
     */
    set_runtime_sync_state(
        IV_G_SYNC_UNSYNC,
        "authenticated synchronization reconciliation started");

    memset(&response, 0, sizeof(response));
    memset(&sync_context, 0, sizeof(sync_context));
    memset(&transaction, 0, sizeof(transaction));
    memset(&callbacks, 0, sizeof(callbacks));

    if (!iv_a_session_keys_ready ||
        !iv_a_operational_state_ready ||
        !iv_a_recovery_state_ready ||
        !iv_a_operational_state.initialized ||
        sock_fd < 0 ||
        IV_G_RECOVERY_CAPABILITY == 0U ||
        IV_G_RECOVERY_CAPABILITY > IV_A_SYNC_MAX_DEPTH) {
        ESP_LOGE(TAG, "Authenticated recovery prerequisites unavailable");
        goto cleanup;
    }

    /*
     * IV-G: provide fresh authenticated energy and offered
     * traffic observations before requesting synchronization
     * authorization.
     *
     * No application packet or operational key evolution
     * is authorized by this observation alone.
     */
    iv_g_operation_measurement_begin(
        &recovery_measurement
    );

    recovery_observation_result =
        iv_g_submit_recovery_observation(
            &observation_deadline_us,
            &observed_server_epoch,
            observation_nonce
        );

    (void)iv_g_operation_measurement_capture(
        &recovery_measurement,
        &recovery_observation_measurement
    );

    if (recovery_observation_result != 0) {

        ESP_LOGE(
            TAG,
            "Authenticated recovery observation failed"
        );

        goto cleanup;
    }

    iv_g_operation_measurement_begin(
        &recovery_measurement
    );

    synchronization_exchange_result =
        perform_iv_a_sync_exchange(
            &response,
            &sync_context,
            observation_deadline_us,
            observed_server_epoch,
            observation_nonce
        );

    (void)iv_g_operation_measurement_capture(
        &recovery_measurement,
        &synchronization_exchange_measurement
    );

    if (synchronization_exchange_result != 0) {
        ESP_LOGE(TAG, "Authenticated synchronization exchange failed");
        goto cleanup;
    }

    authenticated_sync_response_received = true;

    recovery_authorized_interval_id =
        response.control_interval_id;

    recovery_target_epoch =
        response.target_epoch;

    /*
     * The IVSS authentication tag has already been
     * verified against the exact IVSR request context.
     */
    /*
     * The authenticated recovery interval must not precede
     * the latest authenticated runtime configuration.
     *
     * The recovery accounting function independently
     * enforces its own interval high-water mark.
     *
     * Neither check may reset or replenish allowances.
     */
    if (response.control_interval_id <
            minimum_control_interval_id) {

        ESP_LOGE(
            TAG,
            "Recovery authorization precedes authenticated "
            "configuration interval: recovery=%" PRIu64
            ", minimum=%" PRIu64,
            response.control_interval_id,
            minimum_control_interval_id
        );

        goto cleanup;
    }

    if (iv_a_recovery_apply_authenticated_budget(
            &iv_a_recovery_state,
            response.control_interval_id,
            response.recovery_attempts_remaining,
            response.partial_rekeys_remaining,
            response.decision ==
                IV_A_SYNC_REPLAY_REQUIRED) != 0) {
        ESP_LOGE(TAG,
                 "Authenticated controller budget rejected");
        goto cleanup;
    }

    ESP_LOGI(TAG,
             "Controller interval=%" PRIu64
             ", recovery remaining=%u"
             ", partial rekeys remaining=%u"
             ", cumulative local attempts=%" PRIu64,
             iv_a_recovery_state.control_interval_id,
             (unsigned int)
                 iv_a_recovery_state.recovery_attempts_remaining,
             (unsigned int)
                 iv_a_recovery_state.partial_rekeys_remaining,
             iv_a_recovery_state.total_attempts);

    switch (response.decision) {
    case IV_A_SYNC_ALREADY_SYNCHRONIZED:
        if (response.target_epoch != iv_a_operational_state.epoch) {
            ESP_LOGE(TAG, "Authenticated synchronized epoch changed unexpectedly");
            goto cleanup;
        }

        recovery_path =
            IV_G_RECOVERY_PATH_ALREADY_SYNCHRONIZED;

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting.already_synchronized
        );

        ESP_LOGI(TAG, "Device is already synchronized at epoch=%" PRIu64,
                 response.target_epoch);
        result = 0;
        goto cleanup;

    case IV_A_SYNC_PARTIAL_REKEY_REQUIRED:

        if (iv_a_recovery_authorize_partial_rekey(
                &iv_a_recovery_state,
                response.control_interval_id) != 0) {
            ESP_LOGE(TAG,
                     "Authenticated IVSS partial-rekey "
                     "authorization rejected");
            goto cleanup;
        }

        set_runtime_sync_state(
            IV_G_SYNC_UNSYNC,
            "authenticated partial rekey required");

        ESP_LOGW(TAG,
                 "Authenticated synchronization requires IV-E partial rekey: "
                 "device_epoch=%" PRIu64 ", server_epoch=%" PRIu64,
                 iv_a_operational_state.epoch,
                 response.target_epoch);

        recovery_path =
            IV_G_RECOVERY_PATH_DIRECT_PARTIAL_REKEY;

        partial_rekey_invoked = true;

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting
                .direct_partial_rekey_invocations
        );

        recovery_partial_rekey_result =
            iv_a_perform_live_partial_rekey();

        if (recovery_partial_rekey_result != 0) {
            ESP_LOGE(TAG, "IV-E partial rekey failed");
            goto cleanup;
        }

        ESP_LOGI(TAG, "IV-E partial rekey completed successfully");
        result = 0;
        goto cleanup;

    case IV_A_SYNC_REPLAY_REQUIRED:

        /*
         * The IVSS response has already been authenticated
         * against the exact IVSR request context.
         *
         * The authorized replay count is the actual work
         * permitted by the controller for this exchange.
         */
        authorized_replay_depth =
            (uint32_t)response.probability_count;

        if (
            response.target_epoch <=
                iv_a_operational_state.epoch ||
            sync_context.current_epoch !=
                iv_a_operational_state.epoch ||
            authorized_replay_depth == 0U ||
            authorized_replay_depth >
                sync_context.maximum_depth ||
            authorized_replay_depth >
                IV_G_RECOVERY_CAPABILITY ||
            response.target_epoch -
                iv_a_operational_state.epoch !=
                    (uint64_t)authorized_replay_depth
        ) {
            ESP_LOGE(TAG,
                     "Invalid authenticated IV-D replay authorization");
            goto cleanup;
        }

        ESP_LOGI(TAG,
                 "Authenticated recovery authorization: "
                 "requested_capability=%u, "
                 "last_runtime_profile_depth=%d, "
                 "authorized_replay_depth=%u",
                 (unsigned int)sync_context.maximum_depth,
                 recovery_depth,
                 (unsigned int)authorized_replay_depth);

        recovery_path =
            IV_G_RECOVERY_PATH_BOUNDED_REPLAY;

        set_runtime_sync_state(
            IV_G_SYNC_DEGRADED,
            "authenticated bounded epoch mismatch");

        break;

    default:
        ESP_LOGE(TAG, "Unknown authenticated synchronization decision");
        goto cleanup;
    }

    transaction.active_state = &iv_a_operational_state;
    transaction.sync_context = &sync_context;
    transaction.authenticated_partial_rekey = 0U;

    iv_g_operation_measurement_begin(
        &recovery_measurement
    );

    recovery_candidate_result =
        iv_a_recovery_candidate_begin(
            &transaction.candidate,
            &iv_a_operational_state,
            iv_a_session_binding_token,
            CONFIG_DEVICE_ID,
            &response
        );

    (void)iv_g_operation_measurement_capture(
        &recovery_measurement,
        &recovery_candidate_measurement
    );

    if (recovery_candidate_result != 0) {
        ESP_LOGE(TAG, "Could not initialize recovery candidate");
        goto cleanup;
    }

    callbacks.replay_epoch = iv_a_recovery_replay_callback;
    callbacks.verify_candidate = iv_a_recovery_probe_verify_callback;
    callbacks.commit_candidate = iv_a_recovery_commit_callback;
    callbacks.rollback_candidate = iv_a_recovery_rollback_callback;
    callbacks.context = &transaction;

    iv_a_recovery_state.current_epoch = iv_a_operational_state.epoch;

    /*
     * Execute only the reconstruction depth authorized
     * by the authenticated controller response.
     */
    /*
     * IV-G(c): Measure the bounded recovery execution,
     * including deterministic reconstruction, candidate
     * authentication and commit or rollback callbacks.
     *
     * Partial-rekey fallback is outside this boundary.
     */
    iv_g_operation_measurement_begin(
        &recovery_measurement
    );

    bounded_execution_invoked = true;

    iv_g_recovery_counter_increment(
        &iv_g_recovery_accounting
            .bounded_execution_invocations
    );

    recovery_result = iv_a_recovery_execute_measured(
        &iv_a_recovery_state,
        response.target_epoch,
        authorized_replay_depth,
        &callbacks,
        &recovery_work);

    bounded_recovery_result =
        (int)recovery_result;

    (void)iv_g_operation_measurement_capture(
        &recovery_measurement,
        &bounded_recovery_measurement
    );

    /*
     * Account actual completed reconstruction work
     * before any partial-rekey fallback.
     */
    iv_g_recovery_accumulate_work(
        &recovery_work
    );

    /*
     * Merge component observations exactly once.
     *
     * This occurs outside the measured bounded
     * execution interval and before partial-rekey
     * fallback can replace operational state.
     */
    iv_g_recovery_component_aggregate_merge(
        &iv_g_recovery_cumulative_components,
        &iv_g_recovery_invocation_components
    );


    if (recovery_result == IV_A_RECOVERY_SUCCESS) {

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting
                .bounded_execution_successes
        );

    } else {

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting
                .bounded_execution_failures
        );
    }

    if (recovery_result != IV_A_RECOVERY_SUCCESS) {

        set_runtime_sync_state(
            IV_G_SYNC_UNSYNC,
            "bounded deterministic recovery unsuccessful");

        /*
         * recovery.c has already rolled back the candidate when
         * verify_candidate fails. IV-E is permitted only when that
         * callback authenticated an IVSS PARTIAL_REKEY_REQUIRED
         * response using the original IVSR context.
         */
        if (recovery_result ==
                IV_A_RECOVERY_PARTIAL_REKEY_REQUIRED &&
            transaction.authenticated_partial_rekey == 1U) {

            set_runtime_sync_state(
                IV_G_SYNC_UNSYNC,
                "authenticated partial-rekey fallback");

            ESP_LOGW(TAG,
                     "Candidate proof rejected by server; "
                     "authenticated IVSS authorizes IV-E");

            recovery_path =
                IV_G_RECOVERY_PATH_FALLBACK_PARTIAL_REKEY;

            partial_rekey_invoked = true;

            iv_g_recovery_counter_increment(
                &iv_g_recovery_accounting
                    .fallback_partial_rekey_invocations
            );

            recovery_partial_rekey_result =
                iv_a_perform_live_partial_rekey();

            if (recovery_partial_rekey_result != 0) {
                ESP_LOGE(TAG,
                         "IV-E partial rekey after authenticated "
                         "IVSS fallback failed");
                goto cleanup;
            }

            ESP_LOGI(TAG,
                     "IV-E partial rekey completed after "
                     "authenticated recovery fallback");
            result = 0;
            goto cleanup;
        }

        ESP_LOGW(TAG,
                 "IV-D recovery failed without authenticated "
                 "partial-rekey authorization; result=%d",
                 (int)recovery_result);
        goto cleanup;
    }

    ESP_LOGI(TAG,
             "IV-D recovery committed authenticated epoch=%" PRIu64,
             iv_a_operational_state.epoch);

    result = 0;

cleanup:

    mbedtls_platform_zeroize(
        observation_nonce,
        sizeof(observation_nonce)
    );
    /*
     * Candidate initialization may fail before execute().
     * Retire any unused authorization without refund.
     */
    iv_a_recovery_cancel_authorization(
        &iv_a_recovery_state);

    if (transaction.candidate.initialized) {

        /*
         * Account for candidate cleanup outside
         * the bounded recovery executor.
         *
         * The original initialization guard is
         * preserved, preventing redundant rollback.
         */
        iv_g_recovery_candidate_rollback_measured(
            &transaction.candidate,
            IV_G_REC_AUTH_CLEANUP_ROLLBACK
        );
    }

    mbedtls_platform_zeroize(&response, sizeof(response));
    mbedtls_platform_zeroize(&sync_context, sizeof(sync_context));
    mbedtls_platform_zeroize(&transaction, sizeof(transaction));
    mbedtls_platform_zeroize(&callbacks, sizeof(callbacks));

    /*
     * Publish synchronization only after successful
     * authenticated reconciliation and retirement
     * of temporary recovery state.
     */
    if (result == 0) {

        if (!iv_a_session_keys_ready ||
            !iv_a_bootstrap_ready ||
            !iv_a_operational_state_ready ||
            !iv_a_operational_state.initialized ||
            !iv_a_recovery_state_ready ||
            iv_a_recovery_state.recovery_in_progress ||
            iv_a_recovery_state.replay_authorized ||
            iv_a_recovery_state.partial_rekey_authorized) {

            ESP_LOGE(TAG,
                     "Recovery completed without consistent operational state");

            result = -1;

        } else {

            iv_a_recovery_state.current_epoch =
                iv_a_operational_state.epoch;

            iv_a_recovery_state.target_epoch =
                iv_a_operational_state.epoch;

            set_runtime_sync_state(
                IV_G_SYNC_SYNCED,
                "authenticated recovery completed");
        }
    }

    if (result != 0) {
        set_runtime_sync_state(
            IV_G_SYNC_UNSYNC,
            "authenticated recovery failed");
    }

    /*
     * IV-G(c): Capture the final reconciliation boundary.
     *
     * The final result includes operational-state
     * consistency checks and authorization retirement.
     *
     * Measurement publication is outside this boundary.
     */
    const int64_t recovery_invocation_end_us =
        esp_timer_get_time();

    /*
     * Finalize operation accounting after all
     * candidate cleanup and synchronization-state
     * reconciliation have completed.
     *
     * Keep aggregation outside the measured
     * reconciliation duration.
     */
    iv_g_recovery_auth_finalize_invocation(
        &recovery_work
    );

    const bool recovery_invocation_timing_valid =
        recovery_invocation_start_us > 0 &&
        recovery_invocation_end_us >=
            recovery_invocation_start_us;

    const int64_t recovery_invocation_duration_us =
        recovery_invocation_timing_valid
            ? recovery_invocation_end_us -
                recovery_invocation_start_us
            : -1;

    const bool reconciliation_success =
        result == 0;

    if (reconciliation_success) {

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting
                .successful_reconciliations
        );

    } else {

        iv_g_recovery_counter_increment(
            &iv_g_recovery_accounting
                .failed_reconciliations
        );
    }

    /*
     * The resulting epoch is recorded independently
     * of the requested target epoch.
     *
     * Partial rekey may establish a new epoch-zero
     * operational state.
     */
    const bool recovery_resulting_epoch_valid =
        iv_a_operational_state_ready &&
        iv_a_operational_state.initialized;

    const uint64_t recovery_resulting_epoch =
        recovery_resulting_epoch_valid
            ? iv_a_operational_state.epoch
            : UINT64_MAX;

    /*
     * Observe the current local budget state without
     * consuming or replenishing any allowance.
     *
     * These are local snapshots, not a new authenticated
     * controller budget response.
     */
    const bool recovery_budget_snapshot_valid =
        iv_a_recovery_state_ready &&
        iv_a_recovery_state.control_interval_id != 0ULL;

    const uint64_t recovery_budget_interval_id =
        recovery_budget_snapshot_valid
            ? iv_a_recovery_state.control_interval_id
            : 0ULL;

    const uint32_t recovery_attempts_this_interval =
        recovery_budget_snapshot_valid
            ? iv_a_recovery_state.attempts_this_interval
            : 0U;

    const uint32_t recovery_attempts_remaining =
        recovery_budget_snapshot_valid
            ? iv_a_recovery_state.recovery_attempts_remaining
            : 0U;

    const uint32_t partial_rekeys_this_interval =
        recovery_budget_snapshot_valid
            ? iv_a_recovery_state.partial_rekeys_this_interval
            : 0U;

    const uint32_t partial_rekeys_remaining =
        recovery_budget_snapshot_valid
            ? iv_a_recovery_state.partial_rekeys_remaining
            : 0U;

    /*
     * Compare independent reconstruction work with
     * collected component observations.
     *
     * Coverage is diagnostic only and does not
     * determine cryptographic reconciliation success.
     */
    const bool recovery_component_coverage_complete =
        !iv_g_recovery_invocation_components.counter_overflow &&
        iv_g_recovery_invocation_components.replay_observations ==
            recovery_work.replay_callbacks_invoked &&
        iv_g_recovery_invocation_components.successful_replays ==
            recovery_work.replay_callbacks_succeeded &&
        iv_g_recovery_invocation_components.failed_replays ==
            recovery_work.replay_callbacks_failed;

    /*
     * Compare cumulative component observations
     * with independent boot-local replay counters.
     */
    const bool cumulative_component_coverage_complete =
        !iv_g_recovery_cumulative_components.counter_overflow &&
        !iv_g_recovery_work_totals.counter_overflow &&
        iv_g_recovery_cumulative_components.replay_observations ==
            iv_g_recovery_work_totals.replay_callbacks_invoked &&
        iv_g_recovery_cumulative_components.successful_replays ==
            iv_g_recovery_work_totals.replay_callbacks_succeeded &&
        iv_g_recovery_cumulative_components.failed_replays ==
            iv_g_recovery_work_totals.replay_callbacks_failed;

    /*
     * Prepare the protocol-task-owned snapshot only
     * after final reconciliation and accounting.
     *
     * No cryptographic material is included.
     * No recovery allowance is consumed or replenished.
     */
    iv_g_recovery_telemetry_t *record =
        iv_g_recovery_telemetry_prepare();

    /*
     * Invocation identity and authenticated
     * reconciliation outcome.
     */
    record->boot_counter =
        boot_counter;

    record->recovery_invocation_id =
        recovery_invocation_id;

    record->recovery_path =
        (int)recovery_path;

    record->authenticated_sync_response_received =
        authenticated_sync_response_received;

    record->minimum_control_interval_id =
        minimum_control_interval_id;

    record->authorized_control_interval_id =
        recovery_authorized_interval_id;

    record->initial_epoch =
        recovery_initial_epoch;

    record->target_epoch =
        recovery_target_epoch;

    record->resulting_epoch =
        recovery_resulting_epoch;

    record->resulting_epoch_valid =
        recovery_resulting_epoch_valid;

    record->authorized_replay_depth =
        authorized_replay_depth;

    record->bounded_execution_invoked =
        bounded_execution_invoked;

    record->bounded_execution_result =
        bounded_recovery_result;

    record->partial_rekey_invoked =
        partial_rekey_invoked;

    record->partial_rekey_result =
        recovery_partial_rekey_result;

    record->reconciliation_success =
        reconciliation_success;

    record->result =
        result;

    /*
     * Complete reconciliation timing.
     *
     * Snapshot construction and queue submission
     * occur outside this measured interval.
     */
    record->started_at_us =
        recovery_invocation_start_us;

    record->ended_at_us =
        recovery_invocation_end_us;

    record->duration_us =
        recovery_invocation_duration_us;

    record->timing_valid =
        recovery_invocation_timing_valid;

    /*
     * Final local authenticated-budget snapshot.
     */
    record->budget_snapshot_valid =
        recovery_budget_snapshot_valid;

    record->budget_interval_id =
        recovery_budget_interval_id;

    record->recovery_attempts_this_interval =
        recovery_attempts_this_interval;

    record->recovery_attempts_remaining =
        recovery_attempts_remaining;

    record->partial_rekeys_this_interval =
        partial_rekeys_this_interval;

    record->partial_rekeys_remaining =
        partial_rekeys_remaining;

    /*
     * Independent execution and reconstruction
     * accounting, including unsuccessful work.
     */
    record->accounting =
        iv_g_recovery_accounting;

    record->work =
        recovery_work;

    record->cumulative_work =
        iv_g_recovery_work_totals;

    /*
     * Deterministic reconstruction measurements.
     *
     * Preserve invocation-local and boot-cumulative
     * observations independently.
     */
    record->invocation_components =
        iv_g_recovery_invocation_components;

    record->cumulative_components =
        iv_g_recovery_cumulative_components;

    record->component_coverage_complete =
        recovery_component_coverage_complete;

    record->cumulative_component_coverage_complete =
        cumulative_component_coverage_complete;

    /*
     * Proof generation, transmission, reception,
     * response verification, candidate commitment
     * and rollback observations.
     *
     * These records contain measurement metadata,
     * not candidate keys or protocol plaintext.
     */
    memcpy(
        record->auth_operations,
        iv_g_recovery_auth_observations,
        sizeof(record->auth_operations)
    );

    record->cumulative_auth =
        iv_g_recovery_auth_cumulative;

    record->auth_coverage_complete =
        iv_g_recovery_auth_invocation_coverage_complete;

    /*
     * Independently captured operation observations.
     *
     * Preserve uncaptured-operation indicators.
     * Sampled energy windows may overlap and are
     * not additive isolated energy measurements.
     */
    record->recovery_observation =
        recovery_observation_measurement;

    record->synchronization_exchange =
        synchronization_exchange_measurement;

    record->candidate_initialization =
        recovery_candidate_measurement;

    record->bounded_execution =
        bounded_recovery_measurement;

    if (partial_rekey_invoked) {
        iv_g_copy_partial_rekey_observation(
            &record->partial_rekey_observation
        );
    }

    record->recovery_observation_result =
        recovery_observation_result;

    record->synchronization_exchange_result =
        synchronization_exchange_result;

    record->candidate_initialization_result =
        recovery_candidate_result;

    /*
     * Exactly one submission attempt per completed
     * reconciliation invocation.
     *
     * FreeRTOS copies the complete record on successful
     * submission. A full or unavailable queue is
     * accounted as a dropped telemetry record.
     *
     * Telemetry availability must not determine
     * cryptographic reconciliation success.
     */
    (void)iv_g_recovery_telemetry_submit(record);

    return result;
}

static int receive_binary_frame_retryable(
    uint8_t *frame, size_t capacity, size_t *frame_len)
{
    uint8_t prefix[4];
    size_t offset = 0U;
    uint32_t length;

    if (frame == NULL || frame_len == NULL || capacity == 0U ||
        sock_fd < 0) {
        return -1;
    }

    *frame_len = 0U;

    while (offset < sizeof(prefix)) {
        int received = recv(sock_fd, prefix + offset,
                            sizeof(prefix) - offset, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received < 0 &&
            (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return (offset == 0U) ? 1 : -1;
        }
        if (received <= 0) {
            return -1;
        }
        offset += (size_t)received;
    }

    length = ((uint32_t)prefix[0] << 24) |
             ((uint32_t)prefix[1] << 16) |
             ((uint32_t)prefix[2] << 8) |
             (uint32_t)prefix[3];

    if (length == 0U || length > capacity ||
        length > IV_A_IVRP_ENVELOPE_MAX_SIZE) {
        ESP_LOGE(TAG, "Invalid retryable frame length: %lu",
                 (unsigned long)length);
        return -1;
    }

    /* A timeout during the body is fatal: some frame bytes were consumed. */
    if (receive_all(frame, (size_t)length) != 0) {
        return -1;
    }

    *frame_len = (size_t)length;
    return 0;
}


static int receive_line(char *buffer, size_t size)
{
    if (buffer == NULL || size < 2 || sock_fd < 0) {
        return -1;
    }

    buffer[0] = '\0';
    size_t used = 0;

    while (used + 1 < size) {
        char ch;
        int n = recv(sock_fd, &ch, 1, 0);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            const int socket_error = n < 0 ? errno : 0;
            ESP_LOGE(TAG,
                     "TCP JSON reception failed: result=%d, errno=%d, received_bytes=%zu",
                     n, socket_error, used);
            buffer[used] = '\0';
            return -1;
        }

        if (ch == '\n') {
            buffer[used] = '\0';
            return (int)used;
        }

        if (ch != '\r') {
            buffer[used++] = ch;
        }
    }

    buffer[used] = '\0';
    ESP_LOGE(TAG, "Incoming JSON line exceeds the receive buffer");
    return -1;
}


static void iv_a_store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t iv_a_load_u64_be(const uint8_t in[8])
{
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | in[i];
    }
    return value;
}

static int iv_a_json_u64(const cJSON *item, uint64_t *value)
{
    if (!cJSON_IsNumber(item) || value == NULL) return -1;

    double number = item->valuedouble;
    if (!isfinite(number) || number < 0.0 ||
        number > 9007199254740991.0 ||
        floor(number) != number) {
        return -1;
    }

    *value = (uint64_t)number;
    return 0;
}

/*
 * IV-A Subsection A registration:
 *   persistent device counter -> M_reg -> authenticated M_ack
 *   -> persistent session counter.
 *
 * The wire encoding is matched to iv_a_registration_server.py.
 */
static int perform_iv_a_registration(uint64_t *session_counter_out)
{
    int result = -1;
    uint64_t device_counter = 0;
    uint64_t center_counter = 0;
    uint64_t session_counter = 0;

    iv_a_master_keys_t master_keys;
    iv_a_pending_registration_t pending;
    memset(&pending, 0, sizeof(pending));
    memset(&master_keys, 0, sizeof(master_keys));

    uint8_t device_nonce[IV_A_REG_NONCE_SIZE] = {0};
    uint8_t expected_center_nonce[IV_A_REG_NONCE_SIZE] = {0};
    uint8_t supplied_center_nonce[IV_A_REG_NONCE_SIZE] = {0};

    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0;

    uint8_t plaintext[IV_A_REG_MAX_DATA_SIZE] = {0};
    size_t plaintext_length = 0;

    uint8_t ciphertext[IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE] = {0};
    size_t ciphertext_length = 0;

    uint8_t decrypted[IV_A_REG_MAX_DATA_SIZE] = {0};
    size_t decrypted_length = 0;

    char nonce_hex[IV_A_REG_NONCE_SIZE * 2 + 1] = {0};
    char ciphertext_hex[(IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE) * 2 + 1] = {0};
    char rx[RX_BUFFER] = {0};

    if (session_counter_out == NULL) {
        ESP_LOGE(TAG, "Session counter output pointer is NULL");
        goto cleanup;
    }
    *session_counter_out = 0;

    if (iv_a_derive_master_keys(
            device_key, CONFIG_DEVICE_ID, &master_keys) != 0) {
        ESP_LOGE(TAG, "Could not derive IV-A master subkeys");
        goto cleanup;
    }

    /*
     * Reuse an unacknowledged M_reg exactly across reconnects and reboots.
     */
    esp_err_t pending_status = iv_a_load_pending_registration(&pending);

    if (pending_status == ESP_ERR_NVS_NOT_FOUND) {
        if (iv_a_advance_init_counter(&device_counter) != ESP_OK) {
            ESP_LOGE(TAG, "Could not persist device initialization counter");
            goto cleanup;
        }

        if (iv_a_registration_nonce(
                master_keys.k_mac, "INIT", device_counter,
                device_nonce) != 0) {
            ESP_LOGE(TAG, "Could not derive device initialization nonce");
            goto cleanup;
        }

        size_t id_length = strlen(CONFIG_DEVICE_ID);
        if (id_length == 0 || id_length > IV_A_REG_MAX_ID_SIZE ||
            1 + id_length + 8 + sizeof(device_nonce) > sizeof(plaintext)) {
            ESP_LOGE(TAG, "Invalid device identity length");
            goto cleanup;
        }

        plaintext[0] = (uint8_t)id_length;
        memcpy(plaintext + 1, CONFIG_DEVICE_ID, id_length);
        iv_a_store_u64_be(plaintext + 1 + id_length, device_counter);
        memcpy(plaintext + 1 + id_length + 8,
               device_nonce, sizeof(device_nonce));
        plaintext_length = 1 + id_length + 8 + sizeof(device_nonce);

        if (iv_a_registration_aad(
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID, "M_reg",
                device_counter, 0, aad, sizeof(aad), &aad_length) != 0 ||
            iv_a_registration_encrypt(
                master_keys.k_aead, device_nonce,
                aad, aad_length, plaintext, plaintext_length,
                ciphertext, sizeof(ciphertext), &ciphertext_length) != 0) {
            ESP_LOGE(TAG, "Could not construct encrypted M_reg");
            goto cleanup;
        }

        if (ciphertext_length > IV_A_PENDING_REG_CIPHERTEXT_MAX) {
            ESP_LOGE(TAG, "M_reg ciphertext exceeds pending storage capacity");
            goto cleanup;
        }

        pending.version = IV_A_PENDING_REG_VERSION;
        pending.device_counter = device_counter;
        memcpy(pending.nonce, device_nonce, sizeof(device_nonce));
        pending.ciphertext_length = (uint16_t)ciphertext_length;
        memcpy(pending.ciphertext, ciphertext, ciphertext_length);

        if (iv_a_save_pending_registration(&pending) != ESP_OK) {
            ESP_LOGE(TAG, "Could not persist M_reg before transmission");
            goto cleanup;
        }
    } else if (pending_status != ESP_OK) {
        ESP_LOGE(TAG, "Could not load pending registration: %s",
                 esp_err_to_name(pending_status));
        goto cleanup;
    }

    device_counter = pending.device_counter;
    ciphertext_length = pending.ciphertext_length;
    memcpy(device_nonce, pending.nonce, sizeof(device_nonce));
    memcpy(ciphertext, pending.ciphertext, ciphertext_length);

    bytes_to_hex(device_nonce, sizeof(device_nonce), nonce_hex);
    bytes_to_hex(ciphertext, ciphertext_length, ciphertext_hex);

    cJSON *registration = cJSON_CreateObject();
    if (registration == NULL) goto cleanup;

    bool registration_ok =
        cJSON_AddStringToObject(registration, "type", "M_reg") != NULL &&
        cJSON_AddStringToObject(
            registration, "device_id", CONFIG_DEVICE_ID) != NULL &&
        cJSON_AddNumberToObject(
            registration, "counter", (double)device_counter) != NULL &&
        cJSON_AddStringToObject(
            registration, "nonce", nonce_hex) != NULL &&
        cJSON_AddStringToObject(
            registration, "ciphertext", ciphertext_hex) != NULL;

    if (!registration_ok) {
        cJSON_Delete(registration);
        ESP_LOGE(TAG, "Could not construct M_reg JSON");
        goto cleanup;
    }

    int send_result = send_json_line(registration);
    cJSON_Delete(registration);

    if (send_result != 0 || receive_line(rx, sizeof(rx)) < 0) {
        ESP_LOGE(TAG, "M_reg transmission or M_ack reception failed");
        goto cleanup;
    }

    cJSON *ack = cJSON_Parse(rx);
    if (ack == NULL) {
        ESP_LOGE(TAG, "Malformed M_ack JSON");
        goto cleanup;
    }

    cJSON *type = cJSON_GetObjectItemCaseSensitive(ack, "type");
    cJSON *id = cJSON_GetObjectItemCaseSensitive(ack, "device_id");
    cJSON *device_counter_item =
        cJSON_GetObjectItemCaseSensitive(ack, "device_counter");
    cJSON *center_counter_item =
        cJSON_GetObjectItemCaseSensitive(ack, "center_counter");
    cJSON *nonce_item = cJSON_GetObjectItemCaseSensitive(ack, "nonce");
    cJSON *ciphertext_item =
        cJSON_GetObjectItemCaseSensitive(ack, "ciphertext");

    bool fields_valid =
        cJSON_IsString(type) &&
        cJSON_IsString(id) &&
        cJSON_IsString(nonce_item) &&
        cJSON_IsString(ciphertext_item) &&
        strcmp(type->valuestring, "M_ack") == 0 &&
        strcmp(id->valuestring, CONFIG_DEVICE_ID) == 0 &&
        iv_a_json_u64(device_counter_item, &session_counter) == 0 &&
        session_counter == device_counter &&
        iv_a_json_u64(center_counter_item, &center_counter) == 0 &&
        center_counter > 0 &&
        strlen(nonce_item->valuestring) == IV_A_REG_NONCE_SIZE * 2 &&
        (strlen(ciphertext_item->valuestring) % 2) == 0 &&
        strlen(ciphertext_item->valuestring) / 2 ==
            40U + IV_A_REG_TAG_SIZE;

    if (!fields_valid ||
        hex_to_bytes(nonce_item->valuestring,
                     supplied_center_nonce,
                     sizeof(supplied_center_nonce)) != 0) {
        cJSON_Delete(ack);
        ESP_LOGE(TAG, "M_ack fields or counters are invalid");
        goto cleanup;
    }

    size_t received_ciphertext_length =
        strlen(ciphertext_item->valuestring) / 2;

    if (hex_to_bytes(ciphertext_item->valuestring,
                     ciphertext, received_ciphertext_length) != 0) {
        cJSON_Delete(ack);
        ESP_LOGE(TAG, "M_ack ciphertext is invalid hexadecimal");
        goto cleanup;
    }

    cJSON_Delete(ack);

    /* Independently verify the deterministic center nonce. */
    if (iv_a_registration_nonce(
            master_keys.k_mac, "INIT-ACK",
            center_counter, expected_center_nonce) != 0 ||
        memcmp(expected_center_nonce, supplied_center_nonce,
               sizeof(expected_center_nonce)) != 0) {
        ESP_LOGE(TAG, "M_ack center nonce verification failed");
        goto cleanup;
    }

    if (iv_a_registration_aad(
            CONFIG_DEVICE_ID, CONFIG_CENTER_ID, "M_ack",
            center_counter, 1, aad, sizeof(aad), &aad_length) != 0) {
        ESP_LOGE(TAG, "Could not construct M_ack AAD");
        goto cleanup;
    }

    if (iv_a_registration_decrypt(
            master_keys.k_aead, supplied_center_nonce,
            aad, aad_length, ciphertext, received_ciphertext_length,
            decrypted, sizeof(decrypted), &decrypted_length) != 0) {
        ESP_LOGE(TAG, "M_ack AEAD authentication failed");
        goto cleanup;
    }

    /*
     * M_ack plaintext:
     * c_init_i[8] || N_d_init[12] || c_init_C[8] || N_s_init[12].
     */
    if (decrypted_length != 40 ||
        iv_a_load_u64_be(decrypted) != device_counter ||
        memcmp(decrypted + 8, device_nonce, 12) != 0 ||
        iv_a_load_u64_be(decrypted + 20) != center_counter ||
        memcmp(decrypted + 28, supplied_center_nonce, 12) != 0) {
        ESP_LOGE(TAG, "M_ack authenticated contents do not match request");
        goto cleanup;
    }

    /*
     * Advance the persistent session counter only after successful
     * authentication and validation of M_ack.
     */
    if (iv_a_complete_pending_registration(&session_counter) != ESP_OK) {
        ESP_LOGE(TAG, "Could not atomically complete pending registration");
        goto cleanup;
    }

    ESP_LOGI(TAG,
             "IV-A registration accepted: device counter=%llu, "
             "center counter=%llu, session counter=%llu",
             (unsigned long long)device_counter,
             (unsigned long long)center_counter,
             (unsigned long long)session_counter);

    *session_counter_out = session_counter;
    result = 0;

cleanup:
    mbedtls_platform_zeroize(&pending, sizeof(pending));
    iv_a_clear_master_keys(&master_keys);
    mbedtls_platform_zeroize(device_nonce, sizeof(device_nonce));
    mbedtls_platform_zeroize(expected_center_nonce,
                             sizeof(expected_center_nonce));
    mbedtls_platform_zeroize(supplied_center_nonce,
                             sizeof(supplied_center_nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(ciphertext, sizeof(ciphertext));
    mbedtls_platform_zeroize(decrypted, sizeof(decrypted));
    mbedtls_platform_zeroize(nonce_hex, sizeof(nonce_hex));
    mbedtls_platform_zeroize(ciphertext_hex, sizeof(ciphertext_hex));
    mbedtls_platform_zeroize(rx, sizeof(rx));

    return result;
}


/*
 * IV-A authenticated ephemeral X25519 session establishment.
 *
 * Consumes the session counter persisted after successful M_ack.
 * Produces only the bootstrap seed and session-binding token.
 * Application traffic keys belong to subsequent methodology stages.
 */
static int perform_iv_a_session_establishment(uint64_t session_counter)
{
    int result = -1;
    iv_a_master_keys_t master_keys = {0};
    iv_a_x25519_context_t x25519;
    memset(&x25519, 0, sizeof(x25519));

    uint8_t device_public_key[32] = {0};
    uint8_t center_public_key[32] = {0};
    uint8_t shared_secret[32] = {0};
    uint8_t device_nonce[IV_A_REG_NONCE_SIZE] = {0};
    uint8_t expected_center_nonce[IV_A_REG_NONCE_SIZE] = {0};
    uint8_t supplied_center_nonce[IV_A_REG_NONCE_SIZE] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0;

    uint8_t plaintext[IV_A_REG_MAX_DATA_SIZE] = {0};
    size_t plaintext_length = 0;
    uint8_t request_ciphertext[IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE] = {0};
    size_t request_ciphertext_length = 0;
    uint8_t response_ciphertext[IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE] = {0};
    size_t response_ciphertext_length = 0;
    uint8_t decrypted[IV_A_REG_MAX_DATA_SIZE] = {0};
    bool x25519_initialized = false;
    size_t decrypted_length = 0;

    uint64_t response_device_counter = 0;
    uint64_t center_counter = 0;
    iv_a_bootstrap_record_t bootstrap_record = {0};
    iv_a_pending_session_t pending_session = {0};

    uint8_t storage_key[IV_A_KDF_KEY_SIZE] = {0};
    uint8_t private_scalar[IV_A_X25519_KEY_SIZE] = {0};
    uint8_t restored_public_key[IV_A_X25519_KEY_SIZE] = {0};
    uint8_t storage_aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t storage_aad_length = 0;
    size_t private_plaintext_length = 0;

    char nonce_hex[IV_A_REG_NONCE_SIZE * 2 + 1] = {0};
    char public_hex[65] = {0};
    char ciphertext_hex[(IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE) * 2 + 1] = {0};
    char rx[RX_BUFFER] = {0};

    iv_a_bootstrap_ready = false;
    iv_a_operational_state_ready = false;
    iv_a_operational_state_clear(&iv_a_operational_state);
    mbedtls_platform_zeroize(iv_a_bootstrap_seed, sizeof(iv_a_bootstrap_seed));
    mbedtls_platform_zeroize(iv_a_session_binding_token,
                             sizeof(iv_a_session_binding_token));
    mbedtls_platform_zeroize(iv_a_transcript_hash_value,
                             sizeof(iv_a_transcript_hash_value));

    if (session_counter == 0 || session_counter > 9007199254740991ULL) {
        ESP_LOGE(TAG, "Invalid persistent session counter");
        goto cleanup;
    }

    if (iv_a_derive_master_keys(
            device_key, CONFIG_DEVICE_ID, &master_keys) != 0) {
        ESP_LOGE(TAG, "Could not derive IV-A master subkeys");
        goto cleanup;
    }

    /*
     * Recover an existing request before generating another ephemeral key.
     */
    esp_err_t pending_status =
        iv_a_load_pending_session(&pending_session);

    if (pending_status == ESP_OK) {
        if (pending_session.device_session_counter != session_counter ||
            pending_session.private_key_ciphertext_length !=
                IV_A_X25519_KEY_SIZE + IV_A_REG_TAG_SIZE ||
            pending_session.request_ciphertext_length < 70U ||
            pending_session.request_ciphertext_length >
                sizeof(request_ciphertext)) {
            ESP_LOGE(TAG, "Persisted pending session has invalid fields");
            goto cleanup;
        }

        memcpy(device_nonce, pending_session.device_nonce,
               sizeof(device_nonce));
        memcpy(device_public_key, pending_session.device_public_key,
               sizeof(device_public_key));

        if (iv_a_derive_storage_key(
                device_key, CONFIG_DEVICE_ID, storage_key) != 0 ||
            iv_a_registration_aad(
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID,
                "PENDING-X25519", session_counter, 0,
                storage_aad, sizeof(storage_aad),
                &storage_aad_length) != 0 ||
            iv_a_registration_decrypt(
                storage_key,
                pending_session.storage_nonce,
                storage_aad, storage_aad_length,
                pending_session.private_key_ciphertext,
                pending_session.private_key_ciphertext_length,
                private_scalar, sizeof(private_scalar),
                &private_plaintext_length) != 0 ||
            private_plaintext_length != sizeof(private_scalar)) {
            ESP_LOGE(TAG, "Could not decrypt persisted X25519 private key");
            goto cleanup;
        }

        if (iv_a_x25519_restore(
                &x25519, private_scalar,
                device_public_key, restored_public_key) != 0 ||
            memcmp(restored_public_key, device_public_key,
                   sizeof(device_public_key)) != 0) {
            ESP_LOGE(TAG, "Could not restore persisted X25519 key pair");
            goto cleanup;
        }

        x25519_initialized = true;

        memcpy(request_ciphertext,
               pending_session.request_ciphertext,
               pending_session.request_ciphertext_length);
        request_ciphertext_length =
            pending_session.request_ciphertext_length;

        ESP_LOGI(TAG,
                 "Recovered pending M_req for session counter %llu",
                 (unsigned long long)session_counter);

    } else if (pending_status == ESP_ERR_NVS_NOT_FOUND) {

        /* No pending request: generate a fresh X25519 key pair. */
        if (iv_a_registration_nonce(
                master_keys.k_mac, "SESSION",
                session_counter, device_nonce) != 0) {
            ESP_LOGE(TAG, "Could not derive M_req nonce");
            goto cleanup;
        }

        if (iv_a_x25519_init(&x25519, device_public_key) != 0) {
            ESP_LOGE(TAG, "Could not generate ephemeral X25519 key pair");
            goto cleanup;
        }
        x25519_initialized = true;

        if (iv_a_x25519_export_private(
                &x25519, private_scalar) != 0 ||
            iv_a_derive_storage_key(
                device_key, CONFIG_DEVICE_ID, storage_key) != 0) {
            ESP_LOGE(TAG, "Could not prepare private-key persistence");
            goto cleanup;
        }

        esp_fill_random(
            pending_session.storage_nonce,
            sizeof(pending_session.storage_nonce));

        if (iv_a_registration_aad(
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID,
                "PENDING-X25519", session_counter, 0,
                storage_aad, sizeof(storage_aad),
                &storage_aad_length) != 0 ||
            iv_a_registration_encrypt(
                storage_key,
                pending_session.storage_nonce,
                storage_aad, storage_aad_length,
                private_scalar, sizeof(private_scalar),
                pending_session.private_key_ciphertext,
                sizeof(pending_session.private_key_ciphertext),
                &private_plaintext_length) != 0 ||
            private_plaintext_length !=
                sizeof(private_scalar) + IV_A_REG_TAG_SIZE) {
            ESP_LOGE(TAG, "Could not encrypt X25519 private scalar");
            goto cleanup;
        }

        pending_session.private_key_ciphertext_length =
            (uint16_t)private_plaintext_length;

        size_t id_length = strlen(CONFIG_DEVICE_ID);
        if (id_length == 0 || id_length > IV_A_REG_MAX_ID_SIZE ||
            1 + id_length + 8 + sizeof(device_nonce) +
                sizeof(device_public_key) > sizeof(plaintext)) {
            ESP_LOGE(TAG, "Invalid identity or M_req plaintext length");
            goto cleanup;
        }

        /* M_req plaintext: ID_i || c_sess_i || N_d^(s) || A_i. */
        plaintext[0] = (uint8_t)id_length;
        memcpy(plaintext + 1, CONFIG_DEVICE_ID, id_length);
        iv_a_store_u64_be(plaintext + 1 + id_length, session_counter);
        memcpy(plaintext + 1 + id_length + 8,
               device_nonce, sizeof(device_nonce));
        memcpy(plaintext + 1 + id_length + 8 + sizeof(device_nonce),
               device_public_key, sizeof(device_public_key));

        plaintext_length = 1 + id_length + 8 +
                           sizeof(device_nonce) + sizeof(device_public_key);

        if (iv_a_registration_aad(
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID, "M_req",
                session_counter, 0, aad, sizeof(aad), &aad_length) != 0 ||
            iv_a_registration_encrypt(
                master_keys.k_aead, device_nonce,
                aad, aad_length, plaintext, plaintext_length,
                request_ciphertext, sizeof(request_ciphertext),
                &request_ciphertext_length) != 0 ||
            request_ciphertext_length !=
                plaintext_length + IV_A_REG_TAG_SIZE ||
            request_ciphertext_length >
                IV_A_PENDING_SESSION_REQUEST_MAX) {
            ESP_LOGE(TAG, "Could not construct encrypted M_req");
            goto cleanup;
        }

        /*
         * Persist the private key ciphertext and exact request before send.
         */
        pending_session.version = IV_A_PENDING_SESSION_VERSION;
        pending_session.device_session_counter = session_counter;

        memcpy(pending_session.device_nonce,
               device_nonce, sizeof(device_nonce));
        memcpy(pending_session.device_public_key,
               device_public_key, sizeof(device_public_key));
        memcpy(pending_session.request_ciphertext,
               request_ciphertext, request_ciphertext_length);

        pending_session.request_ciphertext_length =
            (uint16_t)request_ciphertext_length;

        esp_err_t persist_pending =
            iv_a_commit_pending_session(&pending_session);

        if (persist_pending != ESP_OK) {
            ESP_LOGE(TAG,
                     "Could not persist pending M_req before transmission: %s",
                     esp_err_to_name(persist_pending));
            goto cleanup;
        }

        ESP_LOGI(TAG,
                 "Encrypted X25519 key and exact M_req persisted before transmission");

    } else {
        ESP_LOGE(TAG, "Could not load pending session: %s",
                 esp_err_to_name(pending_status));
        goto cleanup;
    }

    bytes_to_hex(device_nonce, sizeof(device_nonce), nonce_hex);
    bytes_to_hex(device_public_key, sizeof(device_public_key), public_hex);
    bytes_to_hex(request_ciphertext, request_ciphertext_length,
                 ciphertext_hex);

    cJSON *request = cJSON_CreateObject();
    if (request == NULL) goto cleanup;

    bool request_ok =
        cJSON_AddStringToObject(request, "type", "M_req") != NULL &&
        cJSON_AddStringToObject(request, "device_id", CONFIG_DEVICE_ID) != NULL &&
        cJSON_AddNumberToObject(
            request, "device_counter", (double)session_counter) != NULL &&
        cJSON_AddStringToObject(request, "nonce", nonce_hex) != NULL &&
        cJSON_AddStringToObject(request, "ciphertext", ciphertext_hex) != NULL;

    if (!request_ok) {
        cJSON_Delete(request);
        ESP_LOGE(TAG, "Could not construct M_req JSON");
        goto cleanup;
    }

    int send_result = send_json_line(request);
    cJSON_Delete(request);

    if (send_result != 0) {
        ESP_LOGE(TAG, "IV-A M_req transmission failed");
        goto cleanup;
    }

    if (receive_line(rx, sizeof(rx)) < 0) {
        ESP_LOGE(TAG, "IV-A M_res reception failed");
        goto cleanup;
    }

    cJSON *response = cJSON_Parse(rx);
    if (response == NULL) {
        ESP_LOGE(TAG, "Malformed M_res JSON");
        goto cleanup;
    }

    cJSON *type = cJSON_GetObjectItemCaseSensitive(response, "type");
    cJSON *id = cJSON_GetObjectItemCaseSensitive(response, "device_id");
    cJSON *device_counter_item =
        cJSON_GetObjectItemCaseSensitive(response, "device_counter");
    cJSON *center_counter_item =
        cJSON_GetObjectItemCaseSensitive(response, "center_counter");
    cJSON *nonce_item = cJSON_GetObjectItemCaseSensitive(response, "nonce");
    cJSON *ciphertext_item =
        cJSON_GetObjectItemCaseSensitive(response, "ciphertext");

    bool response_fields_valid =
        cJSON_IsString(type) &&
        cJSON_IsString(id) &&
        cJSON_IsString(nonce_item) &&
        cJSON_IsString(ciphertext_item) &&
        strcmp(type->valuestring, "M_res") == 0 &&
        strcmp(id->valuestring, CONFIG_DEVICE_ID) == 0 &&
        iv_a_json_u64(device_counter_item, &response_device_counter) == 0 &&
        response_device_counter == session_counter &&
        iv_a_json_u64(center_counter_item, &center_counter) == 0 &&
        center_counter == session_counter &&
        strlen(nonce_item->valuestring) == IV_A_REG_NONCE_SIZE * 2 &&
        (strlen(ciphertext_item->valuestring) % 2) == 0 &&
        strlen(ciphertext_item->valuestring) / 2 == 64U + IV_A_REG_TAG_SIZE;

    if (!response_fields_valid ||
        hex_to_bytes(nonce_item->valuestring,
                     supplied_center_nonce,
                     sizeof(supplied_center_nonce)) != 0) {
        cJSON_Delete(response);
        ESP_LOGE(TAG, "M_res fields or counters are invalid");
        goto cleanup;
    }

    response_ciphertext_length =
        strlen(ciphertext_item->valuestring) / 2;

    if (hex_to_bytes(ciphertext_item->valuestring,
                     response_ciphertext, response_ciphertext_length) != 0) {
        cJSON_Delete(response);
        ESP_LOGE(TAG, "M_res ciphertext is invalid hexadecimal");
        goto cleanup;
    }
    cJSON_Delete(response);

    if (iv_a_registration_nonce(
            master_keys.k_mac, "SESSION-RESP",
            center_counter, expected_center_nonce) != 0 ||
        memcmp(expected_center_nonce, supplied_center_nonce,
               sizeof(expected_center_nonce)) != 0) {
        ESP_LOGE(TAG, "M_res deterministic nonce verification failed");
        goto cleanup;
    }

    if (iv_a_registration_aad(
            CONFIG_DEVICE_ID, CONFIG_CENTER_ID, "M_res",
            center_counter, 1, aad, sizeof(aad), &aad_length) != 0) {
        ESP_LOGE(TAG, "Could not construct M_res AAD");
        goto cleanup;
    }

    if (iv_a_registration_decrypt(
            master_keys.k_aead, supplied_center_nonce,
            aad, aad_length, response_ciphertext,
            response_ciphertext_length,
            decrypted, sizeof(decrypted), &decrypted_length) != 0) {
        ESP_LOGE(TAG, "M_res AEAD authentication failed");
        goto cleanup;
    }

    /*
     * M_res plaintext:
     * N_d^(s)[12] || c_sess_C[8] || N_s^(s)[12] || B_C[32].
     */
    if (decrypted_length != 64 ||
        memcmp(decrypted, device_nonce, sizeof(device_nonce)) != 0 ||
        iv_a_load_u64_be(decrypted + 12) != center_counter ||
        memcmp(decrypted + 20, supplied_center_nonce,
               IV_A_REG_NONCE_SIZE) != 0) {
        ESP_LOGE(TAG, "Authenticated M_res contents do not match M_req");
        goto cleanup;
    }

    memcpy(center_public_key, decrypted + 32, sizeof(center_public_key));

    if (iv_a_x25519_compute(
            &x25519, center_public_key, shared_secret) != 0) {
        ESP_LOGE(TAG, "X25519 shared-secret computation failed");
        goto cleanup;
    }

    /*
     * Transcript includes complete ciphertexts and 16-byte AEAD tags.
     */
    if (request_ciphertext_length <= IV_A_REG_TAG_SIZE ||
        response_ciphertext_length <= IV_A_REG_TAG_SIZE ||
        iv_a_session_transcript_hash(
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            session_counter,
            center_counter,
            device_nonce,
            supplied_center_nonce,
            device_public_key,
            center_public_key,
            request_ciphertext,
            request_ciphertext_length,
            response_ciphertext,
            response_ciphertext_length,
            iv_a_transcript_hash_value) != 0) {
        ESP_LOGE(TAG, "Could not compute IV-A handshake transcript");
        goto cleanup;
    }

    if (iv_a_derive_bootstrap_seed(
            shared_secret,
            iv_a_transcript_hash_value,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            iv_a_bootstrap_seed) != 0 ||
        iv_a_derive_session_binding(
            iv_a_transcript_hash_value,
            iv_a_session_binding_token) != 0) {
        ESP_LOGE(TAG, "Could not derive IV-A bootstrap outputs");
        goto cleanup;
    }

    iv_a_clear_session_keys(&iv_a_session_keys);
    iv_a_session_keys_ready = false;

    if (iv_a_derive_session_keys(
            shared_secret,
            iv_a_transcript_hash_value,
            CONFIG_DEVICE_ID,
            &iv_a_session_keys) != 0) {
        ESP_LOGE(TAG, "IV-A synchronization-key derivation failed");
        goto cleanup;
    }

    iv_a_session_keys_ready = true;
    ESP_LOGI(TAG, "IV-A session synchronization key established");

    /*
     * IV-D initial session-key establishment.
     * Use Z, K_temp^(0), and T_sess for K_s^(0).
     * Initial whitening is disabled (p_n = 0), matching the
     * simulation's initial-session configuration.
     *
     * Do this before committing bootstrap: commit removes the
     * pending-session recovery markers from NVS.
     */
    if (iv_a_operational_state_initialize_initial(
            &iv_a_operational_state,
            iv_a_bootstrap_seed,
            shared_secret,
            iv_a_session_binding_token,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f) != 0) {
        ESP_LOGE(TAG, "Initial IV-D operational-state initialization failed");
        goto cleanup;
    }

    /*
     * Persist authenticated IV-A bootstrap outputs atomically.
     * The NVS routine also removes pending session state and session_due.
     */
    bootstrap_record.version = IV_A_BOOTSTRAP_VERSION;
    bootstrap_record.device_session_counter = session_counter;
    bootstrap_record.center_session_counter = center_counter;

    memcpy(bootstrap_record.bootstrap_seed,
           iv_a_bootstrap_seed, sizeof(iv_a_bootstrap_seed));
    memcpy(bootstrap_record.session_binding_token,
           iv_a_session_binding_token,
           sizeof(iv_a_session_binding_token));
    memcpy(bootstrap_record.transcript_hash,
           iv_a_transcript_hash_value,
           sizeof(iv_a_transcript_hash_value));

    esp_err_t persist_err = iv_a_commit_bootstrap(
        &bootstrap_record, device_key,
        CONFIG_DEVICE_ID, CONFIG_CENTER_ID);
    mbedtls_platform_zeroize(&bootstrap_record, sizeof(bootstrap_record));

    if (persist_err != ESP_OK) {
        ESP_LOGE(TAG,
                 "Could not persist authenticated IV-A bootstrap: %s",
                 esp_err_to_name(persist_err));
        goto cleanup;
    }

    iv_a_bootstrap_ready = true;
    iv_a_operational_state_ready = true;
    ESP_LOGI(TAG,
             "IV-A bootstrap and initial IV-D session state committed successfully");
    result = 0;

cleanup:
    if (x25519_initialized) {
        iv_a_x25519_free(&x25519);
    }
    iv_a_clear_master_keys(&master_keys);
    mbedtls_platform_zeroize(&pending_session, sizeof(pending_session));
    mbedtls_platform_zeroize(storage_key, sizeof(storage_key));
    mbedtls_platform_zeroize(private_scalar, sizeof(private_scalar));
    mbedtls_platform_zeroize(restored_public_key,
                             sizeof(restored_public_key));
    mbedtls_platform_zeroize(storage_aad, sizeof(storage_aad));
    mbedtls_platform_zeroize(device_public_key, sizeof(device_public_key));
    mbedtls_platform_zeroize(center_public_key, sizeof(center_public_key));
    mbedtls_platform_zeroize(shared_secret, sizeof(shared_secret));
    mbedtls_platform_zeroize(device_nonce, sizeof(device_nonce));
    mbedtls_platform_zeroize(expected_center_nonce,
                             sizeof(expected_center_nonce));
    mbedtls_platform_zeroize(supplied_center_nonce,
                             sizeof(supplied_center_nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(request_ciphertext, sizeof(request_ciphertext));
    mbedtls_platform_zeroize(response_ciphertext, sizeof(response_ciphertext));
    mbedtls_platform_zeroize(decrypted, sizeof(decrypted));
    mbedtls_platform_zeroize(nonce_hex, sizeof(nonce_hex));
    mbedtls_platform_zeroize(public_hex, sizeof(public_hex));
    mbedtls_platform_zeroize(ciphertext_hex, sizeof(ciphertext_hex));
    mbedtls_platform_zeroize(rx, sizeof(rx));

    if (result != 0) {
        iv_a_bootstrap_ready = false;
        iv_a_operational_state_ready = false;
        iv_a_operational_state_clear(&iv_a_operational_state);
        mbedtls_platform_zeroize(iv_a_bootstrap_seed,
                                 sizeof(iv_a_bootstrap_seed));
        mbedtls_platform_zeroize(iv_a_session_binding_token,
                                 sizeof(iv_a_session_binding_token));
        mbedtls_platform_zeroize(iv_a_transcript_hash_value,
                                 sizeof(iv_a_transcript_hash_value));
    }
    return result;
}


/*
 * Execute one authenticated live IV-E partial-rekey exchange.
 *
 * The caller invokes this function only after receiving and verifying
 * an authenticated IV_A_SYNC_PARTIAL_REKEY_REQUIRED decision in IVSS.
 *
 * This function deliberately does not use ACK timeout as a trigger.
 *
 * If a request is already journaled within the same authenticated
 * session, restore and retransmit its exact bytes. Never reserve a
 * second device counter for the same transaction.
 *
 * A REQUEST_PENDING journal cannot be resumed after a new IV-A
 * session because its request is bound to the previous session token.
 * Such a case is retained and fails closed pending protocol-level
 * recovery.
 *
 * The caller must stop using/reinitialize its data-plane object after
 * this function succeeds because the operational state has changed.
 */

/*
 * IV-G: independent live partial-rekey accounting.
 *
 * These observations do not modify protocol authorization,
 * cryptographic state, persistent counters or residual energy.
 *
 * The live protocol task is the sole producer.
 */

typedef struct {
    uint64_t invocations;
    uint64_t successful_invocations;
    uint64_t failed_invocations;

    uint64_t restore_attempts;
    uint64_t restored_transactions;
    uint64_t unsuccessful_restore_attempts;

    uint64_t new_allowances_consumed;
    uint64_t new_transaction_attempts;
    uint64_t new_transactions_created;
    uint64_t new_transaction_failures;

    uint64_t request_transmission_attempts;
    uint64_t request_transmission_successes;
    uint64_t request_transmission_failures;

    uint64_t response_reception_attempts;
    uint64_t response_reception_successes;
    uint64_t response_reception_failures;

    uint64_t journal_finish_attempts;
    uint64_t network_finish_attempts;
    uint64_t successful_finishes;
    uint64_t failed_finishes;

    uint64_t epoch_zero_postcondition_successes;
    uint64_t epoch_zero_postcondition_failures;

    uint64_t volatile_transaction_aborts;

    bool counter_overflow;

} iv_g_partial_rekey_accounting_t;


typedef struct {
    uint64_t boot_counter;
    uint64_t invocation_id;

    uint64_t initial_epoch;
    uint64_t resulting_epoch;

    bool initial_epoch_valid;
    bool resulting_epoch_valid;

    uint64_t control_interval_id;

    bool prerequisites_satisfied;
    bool master_keys_derived;

    bool restore_invoked;
    int restore_result;
    bool restored_transaction;

    bool allowance_consumed;

    bool begin_invoked;
    int begin_result;
    bool new_transaction_created;

    bool transaction_identity_valid;
    uint64_t transaction_device_counter;
    uint8_t transaction_journal_phase;

    bool adapter_initialized;

    bool transmission_invoked;
    int transmission_result;

    bool transmitted_bytes_valid;
    uint64_t transmitted_frame_payload_bytes;

    bool reception_invoked;
    int reception_result;

    bool received_bytes_valid;
    uint64_t received_frame_payload_bytes;

    bool finish_invoked;
    bool finish_from_journal;
    int finish_result;

    bool replacement_commit_reported;
    bool epoch_zero_postcondition_satisfied;

    bool volatile_transaction_abort_invoked;

    int result;

    iv_g_operation_observation_t invocation_observation;

    iv_g_partial_rekey_accounting_t cumulative;

} iv_g_partial_rekey_invocation_t;


static iv_g_partial_rekey_accounting_t
    iv_g_partial_rekey_accounting = {0};

static iv_g_partial_rekey_invocation_t
    iv_g_partial_rekey_latest = {0};

static void iv_g_copy_partial_rekey_observation(
    iv_g_operation_observation_t *output)
{
    if (output != NULL) {
        *output =
            iv_g_partial_rekey_latest.invocation_observation;
    }
}


static void iv_g_partial_rekey_increment(uint64_t *counter)
{
    if (counter == NULL) {
        return;
    }

    if (*counter == UINT64_MAX) {
        iv_g_partial_rekey_accounting.counter_overflow = true;
        return;
    }

    ++(*counter);
}


static void iv_g_partial_rekey_invocation_initialize(void)
{
    memset(
        &iv_g_partial_rekey_latest,
        0,
        sizeof(iv_g_partial_rekey_latest)
    );

    iv_g_partial_rekey_increment(
        &iv_g_partial_rekey_accounting.invocations
    );

    iv_g_partial_rekey_latest.boot_counter =
        boot_counter;

    iv_g_partial_rekey_latest.invocation_id =
        iv_g_partial_rekey_accounting.invocations;

    iv_g_partial_rekey_latest.initial_epoch =
        UINT64_MAX;

    iv_g_partial_rekey_latest.resulting_epoch =
        UINT64_MAX;

    iv_g_partial_rekey_latest.restore_result = -1;
    iv_g_partial_rekey_latest.begin_result = -1;
    iv_g_partial_rekey_latest.transmission_result = -1;
    iv_g_partial_rekey_latest.reception_result = -1;
    iv_g_partial_rekey_latest.finish_result = -1;
    iv_g_partial_rekey_latest.result = -1;

    if (iv_a_operational_state_ready &&
        iv_a_operational_state.initialized) {

        iv_g_partial_rekey_latest.initial_epoch_valid =
            true;

        iv_g_partial_rekey_latest.initial_epoch =
            iv_a_operational_state.epoch;
    }

    if (iv_a_recovery_state_ready) {

        iv_g_partial_rekey_latest.control_interval_id =
            iv_a_recovery_state.control_interval_id;
    }
}

int iv_a_perform_live_partial_rekey(void)
{
    iv_a_master_keys_t master_keys = {0};

    iv_a_rekey_transaction_t transaction = {0};
    iv_a_rekey_state_adapter_t adapter = {0};
    iv_a_rekey_transaction_callbacks_t callbacks = {0};

    uint8_t response[IV_A_PENDING_REKEY_RESPONSE_MAX] = {0};
    size_t response_length = 0U;

    bool master_keys_ready = false;
    bool adapter_ready = false;
    bool transaction_ready = false;

    int result = -1;

    iv_g_operation_measurement_t
        partial_rekey_measurement = {0};

    iv_g_operation_measurement_begin(
        &partial_rekey_measurement
    );

    iv_g_partial_rekey_invocation_initialize();

    iv_g_partial_rekey_invocation_t *observation =
        &iv_g_partial_rekey_latest;

    if (sock_fd < 0 ||
        !iv_a_session_keys_ready ||
        !iv_a_bootstrap_ready ||
        !iv_a_operational_state_ready ||
        !iv_a_recovery_state_ready ||
        !iv_a_operational_state.initialized ||
        iv_a_recovery_state.control_interval_id == 0U ||
        !iv_a_recovery_state.partial_rekey_authorized ||
        iv_a_recovery_state.recovery_in_progress) {
        ESP_LOGE(TAG,
                 "IV-E cannot start without an active authenticated session");
        goto cleanup;
    }

    observation->prerequisites_satisfied = true;

    /*
     * Derive independent master subkeys. IV-E protocol operations use
     * K_REKEY; checkpoint encryption uses its separate storage key.
     */
    if (iv_a_derive_master_keys(
            device_key, CONFIG_DEVICE_ID, &master_keys) != 0) {
        ESP_LOGE(TAG, "IV-E master-key derivation failed");
        goto cleanup;
    }
    master_keys_ready = true;

    observation->master_keys_derived = true;


    /*
     * First attempt to restore an existing transaction. If no journal
     * exists, create a new request. If a journal exists but is invalid,
     * begin() will refuse to overwrite it.
     */
    observation->restore_invoked = true;

    iv_g_partial_rekey_increment(
        &iv_g_partial_rekey_accounting.restore_attempts
    );

    int restore_result = iv_a_rekey_transaction_restore(
        &transaction,
        master_keys.k_rekey,
        iv_a_session_binding_token,
        CONFIG_DEVICE_ID);

    observation->restore_result = restore_result;

    if (restore_result == 0) {

        observation->restored_transaction = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting.restored_transactions
        );

        /*
         * This is the same authenticated session-bound
         * transaction, not a new partial-rekey attempt.
         * Retire the authorization without another charge.
         */
        iv_a_recovery_state.partial_rekey_authorized = false;

        transaction_ready = true;
        ESP_LOGI(TAG,
                 "Restored existing IV-E transaction: device_counter=%llu phase=%u",
                 (unsigned long long)transaction.device_counter,
                 (unsigned int)transaction.journal_phase);
    } else {

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .unsuccessful_restore_attempts
        );

        uint8_t request[IV_A_PENDING_REKEY_REQUEST_MAX] = {0};
        size_t request_length = 0U;

        /*
         * A new partial-rekey transaction consumes one local
         * allowance before counter reservation, request creation,
         * or persistent journal modification.
         *
         * Failed creation does not refund the allowance.
         */
        if (iv_a_recovery_consume_partial_rekey(
                &iv_a_recovery_state) != 0) {
            ESP_LOGE(TAG,
                     "IV-E partial-rekey interval budget exhausted "
                     "or authorization unavailable");

            mbedtls_platform_zeroize(
                request, sizeof(request));

            goto cleanup;
        }

        observation->allowance_consumed = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .new_allowances_consumed
        );

        ESP_LOGI(TAG,
                 "IV-E attempt charged: interval=%" PRIu64
                 ", interval attempts=%u"
                 ", total attempts=%" PRIu64,
                 iv_a_recovery_state.control_interval_id,
                 (unsigned int)
                     iv_a_recovery_state.partial_rekeys_this_interval,
                 iv_a_recovery_state.total_partial_rekey_attempts);

        observation->begin_invoked = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .new_transaction_attempts
        );

        int begin_result = iv_a_rekey_transaction_begin(
            &transaction,
            master_keys.k_rekey,
            iv_a_session_binding_token,
            CONFIG_DEVICE_ID,
            whitening_probability,
            request,
            sizeof(request),
            &request_length);

        mbedtls_platform_zeroize(request, sizeof(request));

        observation->begin_result = begin_result;

        if (begin_result != 0) {

            iv_g_partial_rekey_increment(
                &iv_g_partial_rekey_accounting
                    .new_transaction_failures
            );
            ESP_LOGE(TAG,
                     "IV-E request creation failed; existing journal "
                     "will not be overwritten (restore=%d begin=%d)",
                     restore_result, begin_result);
            goto cleanup;
        }

        transaction_ready = true;

        observation->new_transaction_created = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .new_transactions_created
        );

        ESP_LOGI(TAG,
                 "Created IV-E request: device_counter=%llu",
                 (unsigned long long)transaction.device_counter);
    }

    observation->transaction_identity_valid =
        transaction_ready && transaction.active;

    if (observation->transaction_identity_valid) {

        observation->transaction_device_counter =
            transaction.device_counter;

        observation->transaction_journal_phase =
            transaction.journal_phase;
    }

    /*
     * Candidate construction remains isolated from the active state.
     * The adapter commits only after transaction_finish() has
     * authenticated and durably accepted the response/checkpoint.
     */
    if (iv_a_rekey_state_adapter_init(
            &adapter,
            &iv_a_operational_state,
            iv_a_session_binding_token,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            transaction.whitening_probability) != 0) {
        ESP_LOGE(TAG, "IV-E candidate-state adapter initialization failed");
        goto cleanup;
    }
    adapter_ready = true;

    observation->adapter_initialized = true;

    iv_a_rekey_state_adapter_get_callbacks(&adapter, &callbacks);

    if (transaction.journal_phase ==
        IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {

        /*
         * The exact authenticated response is already in the journal.
         * finish() reauthenticates that response and completes recovery
         * without accepting a different response from the network.
         */
        observation->finish_invoked = true;
        observation->finish_from_journal = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .journal_finish_attempts
        );

        const int journal_finish_result =
            iv_a_rekey_transaction_finish(
                &transaction,
                master_keys.k_rekey,
                device_key,
                CONFIG_CENTER_ID,
                NULL,
                0U,
                &callbacks);

        observation->finish_result =
            journal_finish_result;

        if (journal_finish_result != 0) {
            ESP_LOGE(TAG,
                     "IV-E could not finish restored authenticated response");
            goto cleanup;
        }

        transaction_ready = false;

    } else if (transaction.journal_phase ==
               IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {

        /*
         * Send the exact request stored in the persistent journal.
         * This is also the retry path after a previous connection loss.
         */
        if (transaction.request_length == 0U ||
            transaction.request_length >
                sizeof(transaction.request)) {
            ESP_LOGE(TAG, "IV-E pending request length is invalid");
            goto cleanup;
        }

        observation->transmission_invoked = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .request_transmission_attempts
        );

        const int transmission_result =
            send_binary_frame(
                transaction.request,
                transaction.request_length);

        observation->transmission_result =
            transmission_result;

        if (transmission_result != 0) {

            iv_g_partial_rekey_increment(
                &iv_g_partial_rekey_accounting
                    .request_transmission_failures
            );
            ESP_LOGE(TAG,
                     "IV-E request transmission failed; journal retained");
            goto cleanup;
        }

        observation->transmitted_bytes_valid = true;

        observation->transmitted_frame_payload_bytes =
            (uint64_t)transaction.request_length;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .request_transmission_successes
        );

        observation->reception_invoked = true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .response_reception_attempts
        );

        const int reception_result =
            receive_binary_frame(
                response,
                sizeof(response),
                &response_length);

        observation->reception_result =
            reception_result;

        if (reception_result != 0) {

            iv_g_partial_rekey_increment(
                &iv_g_partial_rekey_accounting
                    .response_reception_failures
            );
            ESP_LOGE(TAG,
                     "IV-E response reception failed; exact request journal retained");
            goto cleanup;
        }

        observation->received_bytes_valid = true;

        observation->received_frame_payload_bytes =
            (uint64_t)response_length;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .response_reception_successes
        );

        if (response_length == 0U) {
            ESP_LOGE(TAG, "IV-E response is empty");
            goto cleanup;
        }

        observation->finish_invoked = true;
        observation->finish_from_journal = false;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .network_finish_attempts
        );

        const int network_finish_result =
            iv_a_rekey_transaction_finish(
                &transaction,
                master_keys.k_rekey,
                device_key,
                CONFIG_CENTER_ID,
                response,
                response_length,
                &callbacks);

        observation->finish_result =
            network_finish_result;

        if (network_finish_result != 0) {
            ESP_LOGE(TAG,
                     "IV-E response authentication or candidate commit failed");
            goto cleanup;
        }

        transaction_ready = false;

    } else {
        ESP_LOGE(TAG, "IV-E transaction journal phase is unsupported");
        goto cleanup;
    }

    ESP_LOGI(TAG,
             "IV-E partial-rekey transaction authenticated and committed");

    result = 0;

cleanup:

    /*
     * Retire unused authorization on every exit.
     * Never replenish an already consumed allowance here.
     */
    iv_a_recovery_state.partial_rekey_authorized = false;

    if (transaction_ready) {
        /*
         * This clears only volatile transaction memory.
         * A pending persistent request journal is deliberately retained
         * so that a later connection can retry the identical request.
         */
        observation->volatile_transaction_abort_invoked =
            true;

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .volatile_transaction_aborts
        );

        iv_a_rekey_transaction_abort(&transaction);
    }

    if (adapter_ready) {
        iv_a_rekey_state_adapter_clear(&adapter);
    }

    if (master_keys_ready) {
        iv_a_clear_master_keys(&master_keys);
    }

    mbedtls_platform_zeroize(response, sizeof(response));
    mbedtls_platform_zeroize(&callbacks, sizeof(callbacks));

    /*
     * End the complete invocation after protocol cleanup.
     * Capture sampled-window energy without another deduction
     * from the continuously measured residual energy.
     */
    iv_g_operation_measurement_capture(
        &partial_rekey_measurement,
        &observation->invocation_observation
    );

    observation->result = result;

    if (iv_a_operational_state_ready &&
        iv_a_operational_state.initialized) {

        observation->resulting_epoch_valid = true;

        observation->resulting_epoch =
            iv_a_operational_state.epoch;
    }

    if (observation->finish_invoked) {

        if (observation->finish_result == 0) {

            observation->replacement_commit_reported = true;

            iv_g_partial_rekey_increment(
                &iv_g_partial_rekey_accounting
                    .successful_finishes
            );

            observation->epoch_zero_postcondition_satisfied =
                observation->resulting_epoch_valid &&
                observation->resulting_epoch == 0U;

            if (observation->epoch_zero_postcondition_satisfied) {

                iv_g_partial_rekey_increment(
                    &iv_g_partial_rekey_accounting
                        .epoch_zero_postcondition_successes
                );

            } else {

                iv_g_partial_rekey_increment(
                    &iv_g_partial_rekey_accounting
                        .epoch_zero_postcondition_failures
                );
            }

        } else {

            iv_g_partial_rekey_increment(
                &iv_g_partial_rekey_accounting
                    .failed_finishes
            );
        }
    }

    if (result == 0) {

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .successful_invocations
        );

    } else {

        iv_g_partial_rekey_increment(
            &iv_g_partial_rekey_accounting
                .failed_invocations
        );
    }

    observation->cumulative =
        iv_g_partial_rekey_accounting;

    /*
     * The completed observation remains in producer-owned
     * storage until deferred telemetry is integrated.
     *
     * No synchronous telemetry publication is introduced here.
     */

    return result;
}


/*
 * IV-G authenticated observation freshness exchange.
 *
 * This exchange does not consume an application sequence,
 * change the cryptographic epoch, or consume an application
 * arrival.
 *
 * A failed or ambiguous exchange requires connection cleanup.
 * Do not retransmit IVFQ at the application layer because
 * TCP already provides reliable ordered delivery.
 */
#define IV_G_FRESHNESS_LOCAL_TIMEOUT_US 1000000LL


/*
 * Construct an absolute monotonic deadline without overflow.
 */
static int64_t iv_g_freshness_deadline_us(
    int64_t started_us)
{
    if (started_us <= 0 ||
        started_us >
            INT64_MAX - IV_G_FRESHNESS_LOCAL_TIMEOUT_US) {
        return 0;
    }

    return started_us +
           IV_G_FRESHNESS_LOCAL_TIMEOUT_US;
}


/*
 * Check the remaining absolute time budget.
 *
 * The deadline is never restarted following a partial
 * socket operation.
 */
static int64_t iv_g_remaining_deadline_us(
    int64_t deadline_us)
{
    const int64_t now_us = esp_timer_get_time();

    if (now_us <= 0 ||
        deadline_us <= 0 ||
        now_us >= deadline_us) {
        return 0;
    }

    return deadline_us - now_us;
}


/*
 * Wait for socket readiness using the remaining absolute
 * deadline rather than the socket's default timeout.
 *
 * Return 0 on readiness and -1 on expiration or failure.
 */
static int iv_g_wait_socket_until(
    int fd,
    bool writable,
    int64_t deadline_us)
{
    if (fd < 0 || fd >= FD_SETSIZE) {
        return -1;
    }

    while (true) {

        const int64_t remaining_us =
            iv_g_remaining_deadline_us(deadline_us);

        if (remaining_us <= 0) {
            return -1;
        }

        struct timeval timeout = {
            .tv_sec = (long)(remaining_us / 1000000LL),
            .tv_usec = (long)(remaining_us % 1000000LL),
        };

        fd_set ready_fds;

        FD_ZERO(&ready_fds);
        FD_SET(fd, &ready_fds);

        int status = select(
            fd + 1,
            writable ? NULL : &ready_fds,
            writable ? &ready_fds : NULL,
            NULL,
            &timeout
        );

        if (status < 0 && errno == EINTR) {
            continue;
        }

        if (status <= 0) {
            return -1;
        }

        if (iv_g_remaining_deadline_us(
                deadline_us) <= 0) {
            return -1;
        }

        if (FD_ISSET(fd, &ready_fds)) {
            return 0;
        }
    }
}


/*
 * Send all bytes before one absolute deadline.
 *
 * MSG_DONTWAIT prevents a readiness race from invoking
 * the ordinary ten-second blocking socket timeout.
 */
static int iv_g_send_all_until(
    const uint8_t *buffer,
    size_t length,
    int64_t deadline_us)
{
    const int fd = sock_fd;
    size_t offset = 0U;

    if (fd < 0 ||
        buffer == NULL ||
        length == 0U) {
        return -1;
    }

    while (offset < length) {

        if (sock_fd != fd ||
            iv_g_wait_socket_until(
                fd, true, deadline_us) != 0) {
            return -1;
        }

        if (iv_g_remaining_deadline_us(
                deadline_us) <= 0) {
            return -1;
        }

        const int sent = send(
            fd,
            buffer + offset,
            length - offset,
            MSG_DONTWAIT
        );

        if (sent < 0) {

            if (errno == EINTR ||
                errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                continue;
            }

            return -1;
        }

        if (sent == 0) {
            return -1;
        }

        offset += (size_t)sent;
    }

    return iv_g_remaining_deadline_us(
        deadline_us) > 0 ? 0 : -1;
}


/*
 * Receive all bytes before one absolute deadline.
 *
 * A timeout following any partial read is fatal to the
 * current exchange. The caller must terminate the stream.
 */
static int iv_g_receive_all_until(
    uint8_t *buffer,
    size_t length,
    int64_t deadline_us)
{
    const int fd = sock_fd;
    size_t offset = 0U;

    if (fd < 0 ||
        buffer == NULL ||
        length == 0U) {
        return -1;
    }

    while (offset < length) {

        if (sock_fd != fd ||
            iv_g_wait_socket_until(
                fd, false, deadline_us) != 0) {
            return -1;
        }

        if (iv_g_remaining_deadline_us(
                deadline_us) <= 0) {
            return -1;
        }

        const int received = recv(
            fd,
            buffer + offset,
            length - offset,
            MSG_DONTWAIT
        );

        if (received < 0) {

            if (errno == EINTR ||
                errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                continue;
            }

            return -1;
        }

        if (received == 0) {
            return -1;
        }

        offset += (size_t)received;
    }

    return iv_g_remaining_deadline_us(
        deadline_us) > 0 ? 0 : -1;
}


/*
 * Preserve the existing four-byte big-endian framing.
 * Prefix and payload share the same absolute deadline.
 */
static int iv_g_send_binary_frame_until(
    const uint8_t *frame,
    size_t frame_len,
    int64_t deadline_us)
{
    uint8_t prefix[4];

    if (frame == NULL ||
        frame_len == 0U ||
        frame_len > IV_A_IVRP_ENVELOPE_MAX_SIZE ||
        iv_g_remaining_deadline_us(
            deadline_us) <= 0) {
        return -1;
    }

    prefix[0] = (uint8_t)(frame_len >> 24);
    prefix[1] = (uint8_t)(frame_len >> 16);
    prefix[2] = (uint8_t)(frame_len >> 8);
    prefix[3] = (uint8_t)frame_len;

    if (iv_g_send_all_until(
            prefix,
            sizeof(prefix),
            deadline_us) != 0 ||
        iv_g_send_all_until(
            frame,
            frame_len,
            deadline_us) != 0) {
        return -1;
    }

    return 0;
}


/*
 * Receive a complete length-prefixed frame under the
 * same absolute deadline for both prefix and body.
 */
static int iv_g_receive_binary_frame_until(
    uint8_t *frame,
    size_t capacity,
    size_t *frame_len,
    int64_t deadline_us)
{
    uint8_t prefix[4];

    if (frame == NULL ||
        frame_len == NULL ||
        capacity == 0U) {
        return -1;
    }

    *frame_len = 0U;

    if (iv_g_receive_all_until(
            prefix,
            sizeof(prefix),
            deadline_us) != 0) {
        return -1;
    }

    const uint32_t length =
        ((uint32_t)prefix[0] << 24) |
        ((uint32_t)prefix[1] << 16) |
        ((uint32_t)prefix[2] << 8) |
        (uint32_t)prefix[3];

    if (length == 0U ||
        length > capacity ||
        length > IV_A_IVRP_ENVELOPE_MAX_SIZE) {
        return -1;
    }

    if (iv_g_receive_all_until(
            frame,
            (size_t)length,
            deadline_us) != 0) {
        return -1;
    }

    *frame_len = (size_t)length;

    return 0;
}


/*
 * An incomplete or ambiguous CONTROL exchange must not
 * leave a reusable TCP stream.
 *
 * Shutdown prevents subsequent protocol traffic.
 * Existing connection ownership and close handling remain
 * with the device protocol task.
 */
static void iv_g_abort_control_stream(void)
{
    if (sock_fd >= 0) {
        (void)shutdown(sock_fd, SHUT_RDWR);
    }
}


/*
 * Authenticated IV-G freshness exchange outcomes:
 *
 *   0: authenticated IVFS challenge available.
 *   1: authenticated IVFM epoch mismatch.
 *  -1: fatal authentication, transport or protocol failure.
 *
 * IVFM does not authorize cryptographic state modification.
 * Its successful reception establishes a clean protocol
 * boundary for a separate authenticated recovery exchange.
 */
static int obtain_runtime_freshness_challenge(
    char challenge_hex[
        2U * IV_G_FRESHNESS_CHALLENGE_SIZE + 1U
    ],
    int64_t *exchange_started_at_us)
{
    iv_g_freshness_context_t context = {0};

    uint8_t request[IV_G_FRESHNESS_REQUEST_SIZE] = {0};

    uint8_t response[IV_G_FRESHNESS_RESPONSE_SIZE] = {0};

    uint8_t challenge[IV_G_FRESHNESS_CHALLENGE_SIZE] = {0};

    static const char hex_digits[] =
        "0123456789abcdef";

    size_t request_len = 0U;
    size_t response_len = 0U;

    int64_t started_us = 0;
    int64_t completed_us = 0;
    int64_t deadline_us = 0;

    uint64_t authenticated_server_epoch = UINT64_MAX;

    int result = -1;

    if (challenge_hex == NULL ||
        exchange_started_at_us == NULL) {
        goto cleanup;
    }

    challenge_hex[0] = '\0';
    *exchange_started_at_us = 0;

    if (sock_fd < 0 ||
        !runtime_application_sync_ready()) {
        goto cleanup;
    }

    const size_t device_id_length =
        strlen(CONFIG_DEVICE_ID);

    if (device_id_length == 0U ||
        device_id_length >
            IV_G_FRESHNESS_DEVICE_ID_MAX) {
        goto cleanup;
    }

    memcpy(
        context.device_id,
        CONFIG_DEVICE_ID,
        device_id_length
    );

    context.device_id_len =
        (uint8_t)device_id_length;

    memcpy(
        context.t_sess,
        iv_a_session_binding_token,
        sizeof(context.t_sess)
    );

    context.epoch =
        iv_a_operational_state.epoch;

    esp_fill_random(
        context.nonce,
        sizeof(context.nonce)
    );

    if (iv_g_freshness_request_encode(
            iv_a_operational_state.secrets.k_sync,
            &context,
            request,
            sizeof(request),
            &request_len) != 0 ||
        request_len !=
            IV_G_FRESHNESS_REQUEST_SIZE) {

        ESP_LOGE(TAG,
                 "Could not encode freshness request");

        goto cleanup;
    }

    started_us = esp_timer_get_time();

    deadline_us =
        iv_g_freshness_deadline_us(started_us);

    if (deadline_us <= 0) {
        goto cleanup;
    }

    if (iv_g_send_binary_frame_until(
            request,
            request_len,
            deadline_us) != 0) {

        ESP_LOGE(TAG,
                 "Freshness request transmission failed or expired");

        goto cleanup;
    }

    /*
     * Receive exactly one complete authenticated response.
     *
     * IVFS supplies an ordinary freshness challenge.
     * IVFM supplies an authenticated epoch-mismatch
     * indication without issuing a freshness challenge.
     *
     * Any incomplete frame, unexpected response length
     * or transport failure remains fatal.
     */
    if (iv_g_receive_binary_frame_until(
            response,
            sizeof(response),
            &response_len,
            deadline_us) != 0) {

        ESP_LOGE(TAG,
                 "Freshness response reception failed or expired");

        goto cleanup;
    }

    if (
        response_len != IV_G_FRESHNESS_RESPONSE_SIZE &&
        response_len != IV_G_FRESHNESS_MISMATCH_SIZE
    ) {
        ESP_LOGE(TAG,
                 "Unexpected freshness response length");

        goto cleanup;
    }

    /*
     * An IVFM indication is independently authenticated
     * under K_sync and bound to the exact IVFQ request.
     */
    if (
        response_len == IV_G_FRESHNESS_MISMATCH_SIZE &&
        memcmp(response, "IVFM", 4U) == 0
    ) {

        if (iv_g_freshness_mismatch_verify(
                iv_a_operational_state.secrets.k_sync,
                &context,
                response,
                response_len,
                &authenticated_server_epoch) != 0) {

            ESP_LOGE(
                TAG,
                "Freshness epoch-mismatch authentication failed"
            );

            goto cleanup;
        }

        completed_us = esp_timer_get_time();

        if (
            completed_us < started_us ||
            completed_us >= deadline_us
        ) {
            ESP_LOGE(
                TAG,
                "Authenticated epoch mismatch exceeded deadline"
            );

            goto cleanup;
        }

        /*
         * The original local request context must remain
         * unchanged throughout the authenticated exchange.
         */
        if (
            !runtime_application_sync_ready() ||
            !iv_a_session_keys_ready ||
            !iv_a_operational_state_ready ||
            !iv_a_operational_state.initialized ||
            context.epoch != iv_a_operational_state.epoch ||
            memcmp(
                context.t_sess,
                iv_a_session_binding_token,
                sizeof(context.t_sess)
            ) != 0 ||
            authenticated_server_epoch == UINT64_MAX ||
            authenticated_server_epoch <= context.epoch
        ) {
            ESP_LOGE(
                TAG,
                "Authenticated mismatch context is inconsistent"
            );

            goto cleanup;
        }

        /*
         * Suspend ordinary application admission.
         *
         * The authenticated mismatch is evidence that
         * reconciliation is required, not authorization
         * to reconstruct or replace operational keys.
         */
        set_runtime_sync_state(
            IV_G_SYNC_UNSYNC,
            "authenticated server-ahead epoch mismatch"
        );

        ESP_LOGW(
            TAG,
            "Authenticated IVFM received: "
            "device_epoch=%" PRIu64
            ", server_epoch=%" PRIu64
            ", epoch_gap=%" PRIu64
            "; separate authenticated recovery required",
            context.epoch,
            authenticated_server_epoch,
            authenticated_server_epoch - context.epoch
        );

        /*
         * No ordinary challenge is available.
         *
         * The complete IVFM frame has been consumed.
         * Preserve the transport stream for IVRQ.
         */
        result = 1;

        goto cleanup;
    }

    /*
     * Every other response must be an exact IVFS frame.
     */
    if (
        response_len != IV_G_FRESHNESS_RESPONSE_SIZE ||
        memcmp(response, "IVFS", 4U) != 0
    ) {
        ESP_LOGE(
            TAG,
            "Unexpected authenticated freshness response type"
        );

        goto cleanup;
    }

    if (iv_g_freshness_response_verify(
            iv_a_operational_state.secrets.k_sync,
            &context,
            response,
            response_len,
            challenge) != 0) {

        ESP_LOGE(TAG,
                 "Freshness response authentication failed");

        goto cleanup;
    }

    completed_us = esp_timer_get_time();

    if (completed_us < started_us ||
        completed_us >= deadline_us) {

        ESP_LOGE(TAG,
                 "Freshness exchange exceeded absolute deadline");

        goto cleanup;
    }

    if (
        !runtime_application_sync_ready() ||
        context.epoch !=
            iv_a_operational_state.epoch ||
        memcmp(
            context.t_sess,
            iv_a_session_binding_token,
            sizeof(context.t_sess)
        ) != 0
    ) {

        ESP_LOGE(TAG,
                 "Cryptographic state changed during freshness exchange");

        goto cleanup;
    }

    /*
     * Publish the challenge only after authentication,
     * request-context verification and timing checks.
     */
    for (size_t i = 0U;
         i < IV_G_FRESHNESS_CHALLENGE_SIZE;
         ++i) {

        challenge_hex[2U * i] =
            hex_digits[challenge[i] >> 4];

        challenge_hex[2U * i + 1U] =
            hex_digits[challenge[i] & 0x0fU];
    }

    challenge_hex[
        2U * IV_G_FRESHNESS_CHALLENGE_SIZE
    ] = '\0';

    *exchange_started_at_us = started_us;

    ESP_LOGD(
        TAG,
        "Authenticated freshness exchange completed in %lld us",
        (long long)(completed_us - started_us)
    );

    result = 0;

cleanup:

    /*
     * Only fatal failures invalidate the transport stream.
     *
     * A successfully authenticated IVFM response has
     * completed its own transaction and permits the
     * subsequent authenticated recovery exchange.
     */
    if (result < 0) {
        iv_g_abort_control_stream();
    }

    /*
     * Neither fatal failure nor authenticated mismatch
     * supplies a usable ordinary freshness challenge.
     */
    if (result != 0) {

        if (challenge_hex != NULL) {
            mbedtls_platform_zeroize(
                challenge_hex,
                2U * IV_G_FRESHNESS_CHALLENGE_SIZE + 1U
            );
        }

        if (exchange_started_at_us != NULL) {
            *exchange_started_at_us = 0;
        }
    }

    mbedtls_platform_zeroize(
        &context,
        sizeof(context)
    );

    mbedtls_platform_zeroize(
        request,
        sizeof(request)
    );

    mbedtls_platform_zeroize(
        response,
        sizeof(response)
    );

    mbedtls_platform_zeroize(
        challenge,
        sizeof(challenge)
    );

    mbedtls_platform_zeroize(
        &authenticated_server_epoch,
        sizeof(authenticated_server_epoch)
    );

    return result;
}




/*
 * IV-G: authenticated recovery observation.
 *
 * This exchange requires the established synchronization
 * key and session binding, but does not require operational
 * AEAD synchronization.
 *
 * Application traffic remains disabled throughout.
 */

#define IV_G_RO_MEASUREMENT_WAIT_US 2000000LL

static int iv_g_recovery_observation_ready(void)
{
    if (sock_fd < 0 ||
        !iv_a_session_keys_ready ||
        !iv_a_bootstrap_ready ||
        !iv_a_operational_state_ready ||
        !iv_a_operational_state.initialized ||
        !iv_a_recovery_state_ready ||
        iv_a_recovery_state.recovery_in_progress ||
        iv_a_recovery_state.replay_authorized ||
        iv_a_recovery_state.partial_rekey_authorized ||
        iv_a_operational_state.epoch == UINT64_MAX) {
        return 0;
    }

    return 1;
}


/*
 * Wait for measurement readiness before requesting the
 * server challenge. Startup waiting must not consume
 * the authenticated challenge lifetime.
 */
static int iv_g_wait_recovery_measurements(void)
{
    const int64_t started_us =
        esp_timer_get_time();

    float energy = 0.0f;
    int64_t energy_sampled_at_us = 0;

    if (started_us < 0) {
        return -1;
    }

    TickType_t delay_ticks = pdMS_TO_TICKS(10);

    if (delay_ticks == 0) {
        delay_ticks = 1;
    }

    while (iv_g_recovery_observation_ready()) {

        const int64_t now_us =
            esp_timer_get_time();

        if (now_us < started_us ||
            now_us - started_us >=
                IV_G_RO_MEASUREMENT_WAIT_US) {
            return -1;
        }

        if (
            offered_traffic_observation_ready() &&
            update_offered_traffic_rate() == 0 &&
            offered_traffic_sampled_at_us > 0 &&
            read_energy_snapshot(
                &energy,
                &energy_sampled_at_us
            ) == 0
        ) {
            return 0;
        }

        vTaskDelay(delay_ticks);
    }

    return -1;
}


/*
 * Obtain a fresh authenticated challenge, collect current
 * measurements, and transmit the authenticated observation.
 *
 * The same absolute deadline applies to IVRQ, IVRS,
 * IVRO and the subsequent IVSR transmission.
 *
 * Return the authenticated IVRS server epoch together
 * with the original absolute deadline.
 */
static int iv_g_submit_recovery_observation(
    int64_t *observation_deadline_us,
    uint64_t *observed_server_epoch,
    uint8_t observation_nonce[IV_G_RO_NONCE_SIZE])
{
    iv_g_ro_context_t context = {0};
    iv_g_ro_challenge_t challenge = {0};
    iv_g_ro_measurement_t measurement = {0};

    uint8_t request[IV_G_RO_REQUEST_SIZE] = {0};
    uint8_t response[IV_G_RO_RESPONSE_SIZE] = {0};
    uint8_t observation[IV_G_RO_OBSERVATION_SIZE] = {0};

    size_t request_len = 0U;
    size_t response_len = 0U;
    size_t observation_len = 0U;

    int64_t started_us = 0;
    int64_t deadline_us = 0;
    int64_t completed_us = 0;

    int64_t energy_sampled_at_us = 0;

    float energy = 0.0f;

    int result = -1;

    if (observation_deadline_us != NULL) {
        *observation_deadline_us = 0;
    }

    if (observed_server_epoch != NULL) {
        *observed_server_epoch = UINT64_MAX;
    }

    if (observation_nonce != NULL) {
        mbedtls_platform_zeroize(
            observation_nonce,
            IV_G_RO_NONCE_SIZE
        );
    }

    if (
        observation_deadline_us == NULL ||
        observed_server_epoch == NULL ||
        observation_nonce == NULL ||
        !iv_g_recovery_observation_ready()
    ) {
        goto cleanup;
    }

    if (iv_g_wait_recovery_measurements() != 0) {
        ESP_LOGE(
            TAG,
            "Recovery observation measurements unavailable"
        );

        goto cleanup;
    }

    const size_t device_id_length =
        strlen(CONFIG_DEVICE_ID);

    if (device_id_length == 0U ||
        device_id_length > IV_G_RO_DEVICE_ID_MAX) {
        goto cleanup;
    }

    memcpy(
        context.device_id,
        CONFIG_DEVICE_ID,
        device_id_length
    );

    context.device_id_len =
        (uint8_t)device_id_length;

    memcpy(
        context.t_sess,
        iv_a_session_binding_token,
        sizeof(context.t_sess)
    );

    context.device_epoch =
        iv_a_operational_state.epoch;

    esp_fill_random(
        context.nonce,
        sizeof(context.nonce)
    );

    if (iv_g_ro_request_encode(
            iv_a_operational_state.secrets.k_sync,
            &context,
            request,
            sizeof(request),
            &request_len) != 0 ||
        request_len != IV_G_RO_REQUEST_SIZE) {

        ESP_LOGE(TAG, "IVRQ encoding failed");

        goto cleanup;
    }

    /*
     * Start the absolute deadline immediately before
     * transmitting the recovery freshness request.
     */
    started_us = esp_timer_get_time();

    deadline_us =
        iv_g_freshness_deadline_us(started_us);

    if (deadline_us <= 0) {
        goto cleanup;
    }

    if (iv_g_send_binary_frame_until(
            request,
            request_len,
            deadline_us) != 0) {

        ESP_LOGE(TAG, "IVRQ transmission failed");

        goto cleanup;
    }

    if (iv_g_receive_binary_frame_until(
            response,
            sizeof(response),
            &response_len,
            deadline_us) != 0 ||
        response_len != IV_G_RO_RESPONSE_SIZE) {

        ESP_LOGE(TAG, "IVRS reception failed");

        goto cleanup;
    }

    if (iv_g_ro_response_verify(
            iv_a_operational_state.secrets.k_sync,
            &context,
            response,
            response_len,
            &challenge) != 0) {

        ESP_LOGE(TAG, "IVRS authentication failed");

        goto cleanup;
    }

    /*
     * Verify that the established session and device
     * epoch remain unchanged.
     */
    if (!iv_g_recovery_observation_ready() ||
        context.device_epoch !=
            iv_a_operational_state.epoch ||
        memcmp(
            context.t_sess,
            iv_a_session_binding_token,
            sizeof(context.t_sess)
        ) != 0) {
        goto cleanup;
    }

    completed_us = esp_timer_get_time();

    if (completed_us < started_us ||
        completed_us >= deadline_us) {
        goto cleanup;
    }

    /*
     * Collect measurements only after authenticating
     * the server challenge.
     */
    if (update_offered_traffic_rate() != 0 ||
        offered_traffic_sampled_at_us <= 0 ||
        read_energy_snapshot(
            &energy,
            &energy_sampled_at_us
        ) != 0) {

        ESP_LOGE(
            TAG,
            "Fresh recovery measurements unavailable"
        );

        goto cleanup;
    }

    const int64_t measurement_reference_us =
        esp_timer_get_time();

    if (measurement_reference_us < started_us ||
        measurement_reference_us >= deadline_us ||
        measurement_reference_us <
            energy_sampled_at_us ||
        measurement_reference_us <
            offered_traffic_sampled_at_us) {
        goto cleanup;
    }

    const int64_t energy_age_us =
        measurement_reference_us -
        energy_sampled_at_us;

    const int64_t traffic_age_us =
        measurement_reference_us -
        offered_traffic_sampled_at_us;

    if (energy_age_us >
            IV_G_RO_MAX_ENERGY_AGE_US ||
        traffic_age_us >=
            IV_G_RO_TRAFFIC_WINDOW_US) {

        ESP_LOGE(
            TAG,
            "Recovery measurement freshness rejected"
        );

        goto cleanup;
    }

    if (!isfinite(energy) ||
        energy < 0.0f ||
        energy > 1.0f ||
        !isfinite(offered_traffic_pps) ||
        offered_traffic_pps < 0.0f) {
        goto cleanup;
    }

    /*
     * Convert observations to bounded fixed-point
     * representations before wire encoding.
     */
    const double scaled_energy =
        (double)energy *
        (double)IV_G_RO_ENERGY_SCALE;

    const double scaled_traffic =
        (double)offered_traffic_pps *
        (double)IV_G_RO_TRAFFIC_SCALE;

    if (scaled_energy < 0.0 ||
        scaled_energy >
            (double)IV_G_RO_ENERGY_SCALE ||
        scaled_traffic < 0.0 ||
        scaled_traffic >
            (double)UINT32_MAX - 0.5) {
        goto cleanup;
    }

    measurement.energy_scaled =
        (uint32_t)(scaled_energy + 0.5);

    measurement.traffic_scaled =
        (uint32_t)(scaled_traffic + 0.5);

    measurement.energy_age_us =
        (uint32_t)energy_age_us;

    measurement.traffic_age_us =
        (uint32_t)traffic_age_us;

    if (iv_g_ro_observation_encode(
            iv_a_operational_state.secrets.k_sync,
            &context,
            &challenge,
            &measurement,
            observation,
            sizeof(observation),
            &observation_len) != 0 ||
        observation_len !=
            IV_G_RO_OBSERVATION_SIZE) {

        ESP_LOGE(TAG, "IVRO encoding failed");

        goto cleanup;
    }

    if (!iv_g_recovery_observation_ready() ||
        context.device_epoch !=
            iv_a_operational_state.epoch ||
        memcmp(
            context.t_sess,
            iv_a_session_binding_token,
            sizeof(context.t_sess)
        ) != 0) {
        goto cleanup;
    }

    completed_us = esp_timer_get_time();

    if (completed_us < started_us ||
        completed_us >= deadline_us) {
        goto cleanup;
    }

    if (iv_g_send_binary_frame_until(
            observation,
            observation_len,
            deadline_us) != 0) {

        ESP_LOGE(TAG, "IVRO transmission failed");

        goto cleanup;
    }

    completed_us = esp_timer_get_time();

    if (completed_us < started_us ||
        completed_us >= deadline_us) {
        goto cleanup;
    }

    /*
     * Local transmission is not controller acceptance.
     * The following authenticated IVSR/IVSS exchange
     * determines the actual recovery authorization.
     *
     * Preserve the original deadline rather than
     * starting another freshness window.
     */
    *observation_deadline_us = deadline_us;
    *observed_server_epoch = challenge.server_epoch;

    memcpy(
        observation_nonce,
        context.nonce,
        IV_G_RO_NONCE_SIZE
    );

    ESP_LOGI(
        TAG,
        "Authenticated recovery observation transmitted: "
        "device_epoch=%" PRIu64
        ", server_epoch=%" PRIu64
        ", energy=%.6f"
        ", offered_traffic=%.3f"
        ", energy_age_us=%u"
        ", traffic_age_us=%u"
        ", elapsed_us=%lld",
        context.device_epoch,
        challenge.server_epoch,
        (double)energy,
        (double)offered_traffic_pps,
        (unsigned int)measurement.energy_age_us,
        (unsigned int)measurement.traffic_age_us,
        (long long)(completed_us - started_us)
    );

    result = 0;

cleanup:

    if (result != 0) {

        if (observation_deadline_us != NULL) {
            *observation_deadline_us = 0;
        }

        if (observed_server_epoch != NULL) {
            *observed_server_epoch = UINT64_MAX;
        }

        if (observation_nonce != NULL) {
            mbedtls_platform_zeroize(
                observation_nonce,
                IV_G_RO_NONCE_SIZE
            );
        }

        /*
         * Do not continue with IVSR after an ambiguous
         * or unsuccessful recovery observation exchange.
         */
        iv_g_abort_control_stream();
    }

    mbedtls_platform_zeroize(
        &context,
        sizeof(context)
    );

    mbedtls_platform_zeroize(
        &challenge,
        sizeof(challenge)
    );

    mbedtls_platform_zeroize(
        &measurement,
        sizeof(measurement)
    );

    mbedtls_platform_zeroize(
        request,
        sizeof(request)
    );

    mbedtls_platform_zeroize(
        response,
        sizeof(response)
    );

    mbedtls_platform_zeroize(
        observation,
        sizeof(observation)
    );

    return result;
}



/*
 * IV-G: authenticated live synchronization recovery.
 *
 * The caller must establish a clean protocol boundary
 * before invoking this helper.
 *
 * No pending ordinary ACK or configuration response may
 * remain on the transport stream.
 *
 * Preserve the active session, persistent sequence
 * allocator, controller interval high-water mark and
 * accumulated recovery accounting.
 */
static int iv_g_recover_application_data_plane(
    iv_a_data_plane_t *plane,
    uint64_t minimum_control_interval_id,
    bool *runtime_config_ready,
    bool *initial_configuration_completed,
    int64_t *next_control_deadline_us,
    unsigned int *consecutive_control_refreshes,
    uint64_t *first_sequence,
    bool *first_reserved_sequence_pending)
{
    uint64_t replacement_sequence = UINT64_MAX;

    if (
        plane == NULL ||
        minimum_control_interval_id == 0U ||
        runtime_config_ready == NULL ||
        initial_configuration_completed == NULL ||
        next_control_deadline_us == NULL ||
        consecutive_control_refreshes == NULL ||
        first_sequence == NULL ||
        first_reserved_sequence_pending == NULL
    ) {
        return -1;
    }

    /*
     * Immediately suspend application admission.
     *
     * Preserve the previously applied profile values,
     * but do not permit their use until a fresh
     * authenticated configuration has been obtained.
     */
    *runtime_config_ready = false;
    *initial_configuration_completed = false;
    *next_control_deadline_us = 0;
    *first_reserved_sequence_pending = false;

    set_runtime_sync_state(
        IV_G_SYNC_UNSYNC,
        "live authenticated recovery requested");

    if (
        sock_fd < 0 ||
        !plane->initialized ||
        plane->awaiting_ack ||
        plane->retransmission.pending ||
        plane->operational_state !=
            &iv_a_operational_state ||
        !iv_a_session_keys_ready ||
        !iv_a_bootstrap_ready ||
        !iv_a_operational_state_ready ||
        !iv_a_operational_state.initialized ||
        !iv_a_recovery_state_ready ||
        iv_a_recovery_state.recovery_in_progress ||
        iv_a_recovery_state.replay_authorized ||
        iv_a_recovery_state.partial_rekey_authorized
    ) {
        ESP_LOGE(
            TAG,
            "Live recovery prerequisites unavailable"
        );

        goto failure;
    }

    const uint64_t previous_epoch =
        iv_a_operational_state.epoch;

    const uint64_t previous_next_sequence =
        plane->next_sequence;

    ESP_LOGI(
        TAG,
        "Starting live authenticated recovery: "
        "epoch=%" PRIu64
        ", next_sequence=%" PRIu64,
        previous_epoch,
        previous_next_sequence
    );

    /*
     * Retire only the obsolete data-plane context.
     *
     * Do not clear the session keys, operational state,
     * bootstrap state, persistent counters or recovery
     * budget state.
     */
    iv_a_data_plane_clear(plane);

    /*
     * Reuse the complete authenticated recovery
     * transaction:
     *
     *   IVRQ / IVRS / IVRO
     *   IVSR / IVSS
     *   bounded deterministic reconstruction
     *   authenticated candidate proof
     *   authorized partial rekey when required
     */
    if (perform_iv_a_authenticated_recovery(
            minimum_control_interval_id) != 0) {

        ESP_LOGE(
            TAG,
            "Live authenticated recovery failed"
        );

        goto failure;
    }

    if (!runtime_application_sync_ready()) {

        ESP_LOGE(
            TAG,
            "Live recovery did not establish "
            "usable synchronization state"
        );

        goto failure;
    }

    /*
     * Recovery probes may themselves consume persistent
     * packet sequences.
     *
     * Allocate a new sequence only after recovery has
     * completed. Never reuse an abandoned sequence.
     */
    if (
        reserve_next_tx_sequence(
            &replacement_sequence) != 0 ||
        replacement_sequence == UINT64_MAX ||
        replacement_sequence < previous_next_sequence
    ) {
        ESP_LOGE(
            TAG,
            "Invalid post-recovery persistent sequence"
        );

        goto failure;
    }

    if (iv_a_data_plane_init(
            plane,
            &iv_a_operational_state,
            CONFIG_DEVICE_ID,
            iv_a_session_binding_token,
            0U,
            replacement_sequence) != 0) {

        ESP_LOGE(
            TAG,
            "Could not reinitialize recovered data plane"
        );

        goto failure;
    }

    *first_sequence = replacement_sequence;
    *first_reserved_sequence_pending = true;

    /*
     * A new authenticated configuration exchange
     * receives its own bounded refresh allowance.
     *
     * This does not reset cryptographic recovery or
     * partial-rekey accounting.
     */
    *consecutive_control_refreshes = 0U;

    /*
     * Configuration readiness remains false.
     *
     * The next ordinary exchange must therefore be
     * an authenticated CONTROL observation.
     *
     * The caller retains last_applied_interval_id.
     */
    ESP_LOGI(
        TAG,
        "Live authenticated recovery completed: "
        "previous_epoch=%" PRIu64
        ", recovered_epoch=%" PRIu64
        ", reserved_sequence=%" PRIu64
        "; fresh CONTROL configuration required",
        previous_epoch,
        iv_a_operational_state.epoch,
        replacement_sequence
    );

    return 0;

failure:

    iv_a_data_plane_clear(plane);

    *runtime_config_ready = false;
    *initial_configuration_completed = false;
    *next_control_deadline_us = 0;
    *first_reserved_sequence_pending = false;

    set_runtime_sync_state(
        IV_G_SYNC_UNSYNC,
        "live authenticated recovery failed");

    iv_g_abort_control_stream();

    return -1;
}


static int run_application_data_plane(void)
{
    iv_a_data_plane_t plane = {0};
    uint64_t first_sequence = 0U;
    uint8_t packet[IV_A_PACKET_HEADER_SIZE +
                   IV_A_PACKET_MAX_PAYLOAD +
                   IV_A_AEAD_TAG_SIZE] = {0};
    uint8_t ack[IV_A_ACK_MAX_SIZE] = {0};
    uint8_t response[IV_A_PACKET_HEADER_SIZE +
                     IV_A_PACKET_MAX_PAYLOAD +
                     IV_A_AEAD_TAG_SIZE] = {0};
    uint8_t config_plaintext[IV_A_PACKET_MAX_PAYLOAD + 1U] = {0};
    size_t packet_len = 0U;
    size_t ack_len = 0U;
    size_t response_len = 0U;
    size_t config_len = 0U;
    uint8_t ack_status = 0U;
    int result = -1;

    /*
     * No ordinary application traffic is admitted until
     * an authenticated controller configuration has been
     * successfully applied for this connection.
     */
    bool runtime_config_ready = false;

    unsigned int consecutive_control_refreshes = 0U;

    /*
     * Expected same-interval expiration responses are
     * accounted for separately from failed coordination.
     */

    unsigned int consecutive_boundary_refreshes = 0U;

    /*
     * Connection-local monotonic control schedule.
     *
     * Initial configuration and successful live recovery
     * require an immediate authenticated CONTROL exchange.
     *
     * Subsequent CONTROL exchanges follow the validity
     * deadline of the authenticated controller profile.
     *
     * The controller interval high-water mark is retained
     * across live recovery within this connection.
     */
    int64_t next_control_deadline_us = 0;

    /*
     * Independent operational-key deadline.
     *
     * Zero denotes an unavailable authenticated key
     * schedule. A valid runtime configuration is
     * required before application admission.
     *
     * Controller profile validity and operational-key
     * lifetime are separate scheduling quantities.
     */
    int64_t next_key_update_deadline_us = 0;

    /*
     * Consecutive CONTROL exchanges triggered by local
     * key expiry without an authenticated epoch transition.
     */
    unsigned int consecutive_key_refreshes = 0U;

    /*
     * Initial session reconciliation has already supplied
     * an authenticated controller interval.
     *
     * The first runtime configuration must not precede it.
     */
    uint64_t last_applied_interval_id =
        iv_a_recovery_state.control_interval_id;

    /*
     * The authenticated recovery interval is a lower
     * bound, not evidence of a valid runtime profile.
     */

    uint64_t last_valid_profile_interval_id = 0U;
    /*
     * Distinguish first configuration establishment from
     * subsequent refreshes of expired configurations.
     */
    bool initial_configuration_completed = false;
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
    char report[513] = {0};
#else
    char report[256] = {0};
#endif
    char config_body[IV_A_RUNTIME_CONFIG_MAX_BODY_LEN + 1U] = {0};

    if (!runtime_application_sync_ready()) {
        ESP_LOGE(TAG,
                 "Cannot start data plane without authenticated synchronization");
        goto cleanup;
    }

    bool first_reserved_sequence_pending = true;

    if (reserve_next_tx_sequence(&first_sequence) != 0) {
        ESP_LOGE(TAG, "Could not reserve first application sequence");
        goto cleanup;
    }

    if (iv_a_data_plane_init(
            &plane,
            &iv_a_operational_state,
            CONFIG_DEVICE_ID,
            iv_a_session_binding_token,
            0U,
            first_sequence) != 0) {
        ESP_LOGE(TAG, "Could not initialize application data plane");
        goto cleanup;
    }

    ESP_LOGI(TAG,
             "Application data plane started at epoch=%llu sequence=%llu",
             (unsigned long long)iv_a_operational_state.epoch,
             (unsigned long long)first_sequence);

    while (sock_fd >= 0) {

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        const int64_t experiment_deadline_us =
            iv_g_experimental_deadline_us();

        if (experiment_deadline_us <= 0) {
            goto cleanup;
        }

        if (esp_timer_get_time() >=
            experiment_deadline_us) {

            if (plane.awaiting_ack) {
                goto cleanup;
            }

            result =
                IV_G_DATA_PLANE_EXPERIMENT_COMPLETE;

            goto cleanup;
        }

#endif

        if (!runtime_application_sync_ready()) {
            ESP_LOGE(TAG,
                     "Application traffic blocked: synchronization unavailable");
            goto cleanup;
        }

        const bool initial_control_exchange =
            !initial_configuration_completed;
        bool is_control_report =
            !runtime_config_ready;

        bool key_deadline_triggered = false;

        const uint64_t report_start_epoch =
            iv_a_operational_state.epoch;

        if (report_start_epoch == UINT64_MAX) {

            runtime_config_ready = false;

            ESP_LOGE(
                TAG,
                "Reserved operational epoch detected; "
                "closing transport"
            );

            goto cleanup;
        }

        if (runtime_config_ready) {

            int admission_result =
                wait_for_application_admission(
                    next_control_deadline_us,
                    next_key_update_deadline_us);

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

            if (admission_result ==
                IV_G_ADMISSION_EXPERIMENT_COMPLETE) {

                if (plane.awaiting_ack) {
                    goto cleanup;
                }

                result =
                    IV_G_DATA_PLANE_EXPERIMENT_COMPLETE;

                goto cleanup;
            }

#endif

            if (admission_result ==
                IV_G_ADMISSION_KEY_UPDATE_DUE) {

                is_control_report = true;
                key_deadline_triggered = true;

            } else if (admission_result ==
                       IV_G_ADMISSION_CONTROL_DUE) {

                is_control_report = true;

            } else if (admission_result !=
                       IV_G_ADMISSION_APPLICATION) {

                ESP_LOGE(TAG,
                         "Runtime traffic scheduling failed");
                goto cleanup;
            }
        }

        if (
            is_control_report &&
            next_key_update_deadline_us > 0 &&
            esp_timer_get_time() >=
                next_key_update_deadline_us
        ) {
            key_deadline_triggered = true;
        }

        if (key_deadline_triggered) {

            if (report_start_epoch >= UINT64_MAX - 1U) {

                runtime_config_ready = false;

                ESP_LOGE(
                    TAG,
                    "Operational epoch space exhausted: "
                    "epoch=%" PRIu64
                    "; authenticated replacement session required",
                    report_start_epoch
                );

                goto cleanup;
            }

            if (
                consecutive_key_refreshes >=
                    IV_G_MAX_KEY_REFRESH_ATTEMPTS
            ) {
                ESP_LOGE(
                    TAG,
                    "Key-update coordination limit reached; "
                    "closing transport"
                );

                goto cleanup;
            }

            ESP_LOGI(
                TAG,
                "Key deadline triggered CONTROL: "
                "epoch=%" PRIu64
                ", deadline=%" PRId64
                " us, attempt=%u/%u",
                report_start_epoch,
                next_key_update_deadline_us,
                consecutive_key_refreshes + 1U,
                (unsigned int)
                    IV_G_MAX_KEY_REFRESH_ATTEMPTS
            );
        }

        if (is_control_report) {

            /*
             * Obtain an actual offered-traffic observation.
             * Do not consume an application arrival or
             * modify application admission counters.
             */
            while (sock_fd >= 0) {

                if (!runtime_application_sync_ready() ||
                    update_offered_traffic_rate() != 0) {

                    ESP_LOGE(TAG,
                             "Initial control observation failed");
                    goto cleanup;
                }

                if (offered_traffic_observation_ready()) {
                    break;
                }

                TickType_t delay_ticks =
                    pdMS_TO_TICKS(10U);

                if (delay_ticks == 0U) {
                    delay_ticks = 1U;
                }

                vTaskDelay(delay_ticks);
            }

            if (sock_fd < 0) {
                goto cleanup;
            }

        }

        char observation_challenge_hex[
            2U * IV_G_FRESHNESS_CHALLENGE_SIZE + 1U
        ] = {0};

        int64_t freshness_exchange_started_us = 0;
        int64_t freshness_deadline_us = 0;

        if (is_control_report) {

            /*
             * IV-G(c): Measure the authenticated freshness
             * exchange without changing its absolute deadline.
             */
            iv_g_operation_measurement_t freshness_measurement = {0};

            iv_g_operation_measurement_begin(
                &freshness_measurement
            );

            const int freshness_result =
                obtain_runtime_freshness_challenge(
                    observation_challenge_hex,
                    &freshness_exchange_started_us);

            iv_g_operation_measurement_end(
                &freshness_measurement,
                "CONTROL_FRESHNESS_EXCHANGE",
                freshness_result
            );

            /*
             * IVFM establishes authenticated evidence of
             * a server-ahead cryptographic epoch.
             *
             * It does not authorize deterministic replay,
             * partial rekey or operational key modification.
             *
             * The complete IVFM frame has been consumed,
             * and no ordinary freshness challenge has
             * been issued for this transaction.
             */
            if (freshness_result == 1) {

                /*
                 * Suspend application admission immediately.
                 *
                 * Preserve the previously authenticated
                 * controller interval high-water mark.
                 */
                runtime_config_ready = false;
                initial_configuration_completed = false;
                next_control_deadline_us = 0;
                next_key_update_deadline_us = 0;
                consecutive_key_refreshes = 0U;
                consecutive_boundary_refreshes = 0U;

                /*
                 * Confirm the authenticated mismatch
                 * occurred at a clean data-plane boundary.
                 *
                 * No pending protected packet or ACK
                 * transaction may be abandoned in order
                 * to enter live recovery.
                 */
                if (
                    runtime_sync_state != IV_G_SYNC_UNSYNC ||
                    !plane.initialized ||
                    plane.awaiting_ack ||
                    plane.retransmission.pending ||
                    plane.operational_state !=
                        &iv_a_operational_state ||
                    freshness_exchange_started_us != 0 ||
                    observation_challenge_hex[0] != '\0'
                ) {

                    ESP_LOGE(
                        TAG,
                        "Authenticated mismatch did not establish "
                        "a clean recovery boundary"
                    );

                    goto cleanup;
                }

                ESP_LOGW(
                    TAG,
                    "Authenticated epoch mismatch detected "
                    "during CONTROL exchange; "
                    "starting live synchronization recovery"
                );

                /*
                 * Retire temporary ordinary exchange data.
                 *
                 * Persistent sequence allocation, active
                 * session state and recovery accounting
                 * are owned by the recovery orchestration.
                 */
                mbedtls_platform_zeroize(
                    packet,
                    sizeof(packet)
                );

                mbedtls_platform_zeroize(
                    ack,
                    sizeof(ack)
                );

                mbedtls_platform_zeroize(
                    response,
                    sizeof(response)
                );

                mbedtls_platform_zeroize(
                    config_plaintext,
                    sizeof(config_plaintext)
                );

                mbedtls_platform_zeroize(
                    config_body,
                    sizeof(config_body)
                );

                mbedtls_platform_zeroize(
                    report,
                    sizeof(report)
                );

                mbedtls_platform_zeroize(
                    observation_challenge_hex,
                    sizeof(observation_challenge_hex)
                );

                packet_len = 0U;
                ack_len = 0U;
                response_len = 0U;
                config_len = 0U;
                ack_status = 0U;

                freshness_exchange_started_us = 0;
                freshness_deadline_us = 0;

                /*
                 * Preserve the controller interval
                 * high-water mark across live recovery.
                 */
                const uint64_t previous_interval_id =
                    last_applied_interval_id;

                /*
                 * Execute the existing authenticated
                 * recovery procedure:
                 *
                 * IVRQ / IVRS / IVRO
                 * IVSR / IVSS
                 * Authorized bounded reconstruction
                 * Authenticated candidate confirmation
                 * Authorized partial rekey if necessary
                 *
                 * The helper also reserves a fresh
                 * persistent sequence and reconstructs
                 * the application data-plane context.
                 */
                if (iv_g_recover_application_data_plane(
                        &plane,
                        previous_interval_id,
                        &runtime_config_ready,
                        &initial_configuration_completed,
                        &next_control_deadline_us,
                        &consecutive_control_refreshes,
                        &first_sequence,
                        &first_reserved_sequence_pending
                    ) != 0) {

                    ESP_LOGE(
                        TAG,
                        "Authenticated live recovery failed"
                    );

                    goto cleanup;
                }

                /*
                 * Successful cryptographic reconciliation
                 * alone must not authorize application
                 * transmission.
                 *
                 * A fresh authenticated CONTROL
                 * configuration remains mandatory.
                 */
                if (
                    sock_fd < 0 ||
                    !runtime_application_sync_ready() ||
                    !plane.initialized ||
                    plane.awaiting_ack ||
                    plane.retransmission.pending ||
                    plane.operational_state !=
                        &iv_a_operational_state ||
                    runtime_config_ready ||
                    initial_configuration_completed ||
                    next_control_deadline_us != 0 ||
                    next_key_update_deadline_us != 0 ||
                    consecutive_control_refreshes != 0U ||
                    !first_reserved_sequence_pending ||
                    first_sequence == UINT64_MAX ||
                    plane.next_sequence != first_sequence ||
                    last_applied_interval_id !=
                        previous_interval_id
                ) {

                    ESP_LOGE(
                        TAG,
                        "Live recovery did not preserve "
                        "required data-plane invariants"
                    );

                    goto cleanup;
                }

                ESP_LOGI(
                    TAG,
                    "Live synchronization recovery completed; "
                    "epoch=%" PRIu64
                    ", next_sequence=%" PRIu64
                    ", retained_control_interval=%" PRIu64
                    "; restarting authenticated CONTROL",
                    iv_a_operational_state.epoch,
                    first_sequence,
                    last_applied_interval_id
                );

                /*
                 * Restart the scheduling loop.
                 *
                 * This is essential because the current
                 * iteration's initial_control_exchange
                 * and is_control_report values were
                 * computed before recovery.
                 *
                 * The next iteration recomputes them
                 * from the recovered state.
                 *
                 * No ordinary report is constructed
                 * using the obsolete freshness context.
                 */
                continue;
            }

            /*
             * Every outcome other than authenticated
             * IVFS success or authenticated IVFM recovery
             * is fatal to the current connection.
             */
            if (freshness_result != 0) {

                ESP_LOGE(
                    TAG,
                    "CONTROL observation freshness exchange failed"
                );

                goto cleanup;
            }

            freshness_deadline_us =
                iv_g_freshness_deadline_us(
                    freshness_exchange_started_us);

            if (freshness_deadline_us <= 0 ||
                iv_g_remaining_deadline_us(
                    freshness_deadline_us) <= 0) {

                ESP_LOGE(TAG,
                         "CONTROL freshness deadline unavailable");

                goto cleanup;
            }
        }

        /*
         * Measurement ages are evaluated only after the
         * server challenge has been authenticated.
         */
        const int64_t observation_time_us =
            esp_timer_get_time();

        float reported_energy = 0.0f;
        int64_t energy_sampled_at_us = 0;

        /*
         * Refresh the offered-load observation immediately
         * before constructing the authenticated report.
         */
        if (update_offered_traffic_rate() != 0 ||
            offered_traffic_sampled_at_us <= 0) {
            ESP_LOGE(TAG,
                     "Refusing telemetry without a complete traffic observation");
            goto cleanup;
        }

        if (read_energy_snapshot(
                &reported_energy,
                &energy_sampled_at_us) != 0) {
            ESP_LOGE(TAG,
                     "Refusing telemetry without a fresh valid energy snapshot");
            goto cleanup;
        }

        const int64_t measurement_reference_us =
            esp_timer_get_time();

        if (measurement_reference_us < energy_sampled_at_us ||
            measurement_reference_us <
                offered_traffic_sampled_at_us) {
            ESP_LOGE(TAG,
                     "Invalid runtime observation timestamps");
            goto cleanup;
        }

        const int64_t energy_age_us =
            measurement_reference_us - energy_sampled_at_us;

        const int64_t traffic_age_us =
            measurement_reference_us -
            offered_traffic_sampled_at_us;

        if (energy_age_us > ENERGY_SNAPSHOT_MAX_AGE_US ||
            traffic_age_us >= APP_TRAFFIC_SECOND_US) {
            ESP_LOGE(TAG,
                     "Runtime observation exceeded local freshness bound");
            goto cleanup;
        }

        ESP_LOGD(TAG,
                 "Observation ages: energy=%lld us traffic=%lld us",
                 (long long)energy_age_us,
                 (long long)traffic_age_us);

        /*
         * The offered traffic rate was obtained from the
         * independent application source during admission.
         */
        int report_len = snprintf(
            report, sizeof(report),
            "type=%s;energy=%.3f;traffic=%.3f;sync=%s;"
            "energy_age_us=%llu;traffic_age_us=%llu",
            is_control_report ? "CONTROL" : "APPLICATION",
            (double)reported_energy,
            (double)offered_traffic_pps,
            runtime_sync_state_name(runtime_sync_state),
            (unsigned long long)energy_age_us,
            (unsigned long long)traffic_age_us
        );

        if (report_len <= 0 || (size_t)report_len >= sizeof(report)) {
            ESP_LOGE(TAG, "Could not construct telemetry report");
            goto cleanup;
        }

        if (is_control_report) {

            const size_t used = (size_t)report_len;

            int appended = snprintf(
                report + used,
                sizeof(report) - used,
                ";challenge=%s",
                observation_challenge_hex
            );

            if (appended <= 0 ||
                (size_t)appended >=
                    sizeof(report) - used) {

                ESP_LOGE(TAG,
                         "Could not bind challenge to CONTROL report");

                goto cleanup;
            }

            report_len += appended;

            if (iv_g_remaining_deadline_us(
                    freshness_deadline_us) <= 0) {

                ESP_LOGE(TAG,
                         "CONTROL observation exceeded freshness deadline");

                goto cleanup;
            }
        }


#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (!is_control_report) {

            const size_t target_payload =
                CONFIG_IV_G_EXPERIMENTAL_PAYLOAD_BYTES;

            if ((target_payload != 64U &&
                 target_payload != 128U &&
                 target_payload != 256U &&
                 target_payload != 512U) ||
                target_payload >= sizeof(report) ||
                target_payload > IV_A_PACKET_MAX_PAYLOAD) {

                ESP_LOGE(
                    TAG,
                    "Invalid experimental payload size"
                );

                goto cleanup;
            }

            /*
             * Compact experimental APPLICATION format:
             *
             * A1;energy;traffic;sync;energy_age;traffic_age
             *
             * The existing authenticated telemetry values
             * are preserved. Trailing ASCII spaces provide
             * deterministic fixed-length padding.
             */

            report_len = snprintf(
                report,
                sizeof(report),
                "A1;%.3f;%.3f;%s;%llu;%llu",
                (double)reported_energy,
                (double)offered_traffic_pps,
                runtime_sync_state_name(runtime_sync_state),
                (unsigned long long)energy_age_us,
                (unsigned long long)traffic_age_us
            );

            if (report_len <= 0 ||
                (size_t)report_len > target_payload) {

                ESP_LOGE(
                    TAG,
                    "Experimental telemetry exceeds payload size"
                );

                goto cleanup;
            }

            memset(
                report + report_len,
                ' ',
                target_payload - (size_t)report_len
            );

            report[target_payload] = '\0';

            report_len = (int)target_payload;
        }

#endif

        if ((size_t)report_len >
            IV_A_PACKET_MAX_PAYLOAD) {

            ESP_LOGE(TAG,
                     "Telemetry exceeds protected payload capacity");

            goto cleanup;
        }

        /*
         * Every new protected report consumes one sequence
         * from the persistent allocator.
         *
         * The initial sequence was reserved before data-plane
         * initialization. Subsequent sequences must not be
         * generated independently of the persistent allocator.
         */
        if (!is_control_report) {

            const int deadline_status =
                iv_g_application_deadline_status(
                    next_control_deadline_us,
                    next_key_update_deadline_us);

            if (deadline_status == IV_G_ADMISSION_FAILURE) {
                goto cleanup;
            }

            if (
                deadline_status !=
                    IV_G_ADMISSION_APPLICATION
            ) {
                ESP_LOGW(
                    TAG,
                    "Admitted application abandoned before "
                    "sequence reservation: deadline expired"
                );

                mbedtls_platform_zeroize(
                    report, sizeof(report));

                runtime_config_ready = false;

                continue;
            }
        }

        uint64_t reserved_sequence = 0ULL;

        if (first_reserved_sequence_pending) {
            reserved_sequence = first_sequence;
            first_reserved_sequence_pending = false;
        } else {
            if (reserve_next_tx_sequence(
                    &reserved_sequence) != 0) {
                ESP_LOGE(TAG,
                         "Could not reserve telemetry sequence");
                goto cleanup;
            }
        }

        if (plane.awaiting_ack ||
            reserved_sequence == UINT64_MAX ||
            reserved_sequence < plane.next_sequence) {
            ESP_LOGE(TAG,
                     "Invalid persistent telemetry sequence");
            goto cleanup;
        }

        if (!is_control_report) {

            const int deadline_status =
                iv_g_application_deadline_status(
                    next_control_deadline_us,
                    next_key_update_deadline_us);

            if (deadline_status == IV_G_ADMISSION_FAILURE) {
                goto cleanup;
            }

            if (
                deadline_status !=
                    IV_G_ADMISSION_APPLICATION
            ) {
                /*
                 * Permanently retire the reserved sequence.
                 * It must not be reused by a subsequent report.
                 */
                plane.next_sequence =
                    reserved_sequence + 1ULL;

                ESP_LOGW(
                    TAG,
                    "Application abandoned before AEAD: "
                    "reserved sequence retired"
                );

                mbedtls_platform_zeroize(
                    report, sizeof(report));

                runtime_config_ready = false;

                continue;
            }
        }

        plane.next_sequence = reserved_sequence;

        /*
         * IV-G(c): Measure packet protection independently
         * of subsequent socket transmission.
         */
        iv_g_operation_measurement_t protection_measurement = {0};

        iv_g_operation_measurement_begin(
            &protection_measurement
        );

        const int protection_result =
            iv_a_data_plane_protect(
                &plane,
                (const uint8_t *)report,
                (size_t)report_len,
                packet,
                sizeof(packet),
                &packet_len
            );

        iv_g_operation_measurement_end(
            &protection_measurement,
            is_control_report
                ? "CONTROL_PACKET_PROTECTION"
                : "APPLICATION_PACKET_PROTECTION",
            protection_result
        );

        if (protection_result != 0) {
            ESP_LOGE(TAG, "Could not protect telemetry report");
            goto cleanup;
        }

        /*
         * Record the initial application transmission attempt.
         *
         * Failed attempts still consume the transmission
         * opportunity. Retransmissions below do not generate
         * new application arrivals.
         */
        /*
         * The initial application transmission timestamp
         * is published below, after the final deadline check.
         */

        if (is_control_report) {

            /*
             * Sequence reservation and AEAD protection may have
             * consumed part of the remaining freshness budget.
             * Never transmit an expired CONTROL observation.
             */
            if (iv_g_remaining_deadline_us(
                    freshness_deadline_us) <= 0) {

                ESP_LOGE(TAG,
                         "CONTROL expired before protected transmission");

                goto cleanup;
            }

            iv_g_operation_measurement_t control_tx_measurement = {0};

            iv_g_operation_measurement_begin(
                &control_tx_measurement
            );

            /*
             * Measurement initialization must not extend
             * or restart the authenticated freshness deadline.
             */
            if (iv_g_remaining_deadline_us(
                    freshness_deadline_us) <= 0) {

                ESP_LOGE(TAG,
                         "CONTROL expired during measurement preparation");

                goto cleanup;
            }

            const int control_tx_result =
                iv_g_send_binary_frame_until(
                    packet,
                    packet_len,
                    freshness_deadline_us
                );

            iv_g_operation_measurement_end(
                &control_tx_measurement,
                "CONTROL_PACKET_TRANSMISSION",
                control_tx_result
            );

            if (control_tx_result != 0) {

                ESP_LOGE(TAG,
                         "Protected CONTROL transmission failed or expired");

                goto cleanup;
            }

        } else {

            /*
             * Capture the energy snapshot before the final
             * application deadline and rate authorization.
             *
             * No snapshot acquisition or measurement logging
             * may intervene between the final authorization
             * and the initial socket transmission.
             */
            iv_g_operation_measurement_t tx_measurement = {0};

            iv_g_operation_measurement_begin(
                &tx_measurement
            );

            const int final_transmission_status =
                iv_g_application_deadline_status(
                    next_control_deadline_us,
                    next_key_update_deadline_us);

            if (
                final_transmission_status !=
                    IV_G_ADMISSION_APPLICATION
            ) {
                ESP_LOGW(
                    TAG,
                    "Protected application blocked before "
                    "initial transmission: deadline or "
                    "synchronization invalid"
                );

                /*
                 * A protected transaction is already pending.
                 * Fail closed rather than overwrite it or
                 * reuse its sequence.
                 */
                goto cleanup;
            }

            /*
             * IV-G: independently enforce the authenticated
             * application transmission limit at the actual
             * initial transmission boundary.
             *
             * Scheduler admission alone does not replace
             * this final enforcement check.
             */
            const int final_effective_rate =
                effective_application_rate();

            if (final_effective_rate <= 0) {

                ESP_LOGE(
                    TAG,
                    "Invalid effective application "
                    "transmission rate"
                );

                goto cleanup;
            }

            const int64_t final_minimum_interval_us =
                (APP_TRAFFIC_SECOND_US +
                 final_effective_rate - 1) /
                    final_effective_rate;

            const int64_t transmission_attempt_us =
                esp_timer_get_time();

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

            if (transmission_attempt_us >=
                experiment_deadline_us) {

                /*
                 * The protected packet has not been sent.
                 * Retire it without reusing its sequence.
                 */
                result =
                    IV_G_DATA_PLANE_EXPERIMENT_COMPLETE;

                goto cleanup;
            }

#endif

            if (
                transmission_attempt_us <= 0 ||
                (
                    application_last_tx_us != 0 &&
                    (
                        transmission_attempt_us <
                            application_last_tx_us ||
                        transmission_attempt_us -
                            application_last_tx_us <
                                final_minimum_interval_us
                    )
                )
            ) {

                ESP_LOGE(
                    TAG,
                    "IV_G_APPLICATION_RATE_BLOCKED: "
                    "effective_rate=%d, "
                    "minimum_interval_us=%" PRId64 ", "
                    "previous_tx_us=%" PRId64 ", "
                    "attempt_us=%" PRId64,
                    final_effective_rate,
                    final_minimum_interval_us,
                    application_last_tx_us,
                    transmission_attempt_us
                );

                /*
                 * A protected transaction already exists.
                 * Do not reuse its sequence or overwrite
                 * the pending retransmission context.
                 */
                goto cleanup;
            }

            /*
             * Recheck both authenticated deadlines using
             * the same timestamp used for rate enforcement.
             */
            if (
                transmission_attempt_us >=
                    next_control_deadline_us ||
                transmission_attempt_us >=
                    next_key_update_deadline_us
            ) {

                ESP_LOGW(
                    TAG,
                    "Application authorization expired "
                    "at transmission-rate boundary"
                );

                goto cleanup;
            }

            /*
             * Charge the initial transmission opportunity
             * before attempting transport delivery.
             *
             * Failed sends retain this timestamp.
             * Reliability retransmissions do not modify it.
             */
            if (
                application_tx_attempt_total == UINT64_MAX ||
                application_tx_completed_total == UINT64_MAX
            ) {

                ESP_LOGE(
                    TAG,
                    "Application transmission counter exhausted"
                );

                goto cleanup;
            }

            application_last_tx_us =
                transmission_attempt_us;

            application_tx_attempt_total++;

            /*
             * Align the operation timing boundary with the
             * authorized transmission-attempt timestamp.
             *
             * The energy snapshot remains the one captured
             * before final authorization.
             */
            tx_measurement.started_at_us =
                transmission_attempt_us;

            tx_measurement.active =
                transmission_attempt_us > 0;

            const int tx_result =
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
                iv_g_udp_send_application_frame(
                    experimental_udp_fd,
                    packet,
                    packet_len
                );
#else
                send_binary_frame(
                    packet, packet_len
                );
#endif

            iv_g_operation_measurement_end(
                &tx_measurement,
                "INITIAL_PACKET_TRANSMISSION",
                tx_result
            );

            if (tx_result != 0) {

                ESP_LOGW(TAG,
                         "Telemetry transmission failed");

                goto cleanup;
            }

            application_tx_completed_total++;

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

            char experimental_session_id[65];

            static const char session_hex_digits[] =
                "0123456789abcdef";

            for (size_t i = 0U; i < 32U; ++i) {

                const uint8_t value =
                    plane.pending_context.t_sess[i];

                experimental_session_id[2U * i] =
                    session_hex_digits[value >> 4U];

                experimental_session_id[2U * i + 1U] =
                    session_hex_digits[value & 0x0FU];
            }

            experimental_session_id[64] = '\0';

            ESP_LOGI(
                TAG,
                "IV_E_APPLICATION_TRANSMITTED: "
                "device_id=%s, "
                "session_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "epoch=%" PRIu64 ", "
                "sequence=%" PRIu64 ", "
                "payload_bytes=%u, "
                "transmitted_at_us=%" PRId64 ", "
                "offered_load_pps=%u, "
                "configured_loss_percent=%u",
                CONFIG_DEVICE_ID,
                experimental_session_id,
                energy_run_id,
                plane.pending_context.epoch,
                plane.pending_context.sequence,
                (unsigned int)report_len,
                transmission_attempt_us,
                (unsigned int)CONFIG_APP_OFFERED_LOAD_PPS,
                (unsigned int)CONFIG_IV_G_EXPERIMENTAL_LOSS_PERCENT
            );

#endif
        }

        /*
         * Wait for the ACK. A retry is permitted only if the socket
         * timed out before consuming any byte of the next frame.
         */
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
        bool udp_response_authenticated = false;
        uint8_t udp_authenticated_status =
            IV_A_ACK_STATUS_REJECTED;
#endif

        {
            int ack_received = 0;
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
            bool udp_transaction_abandoned = false;
#endif

            for (unsigned retry = 0U; retry <= IV_A_RMAX; ++retry) {
                iv_g_operation_measurement_t ack_rx_measurement = {0};

                iv_g_operation_measurement_begin(
                    &ack_rx_measurement
                );

                int receive_status;

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

                if (!is_control_report) {

                    const int64_t udp_deadline_us =
                        esp_timer_get_time() +
                        IV_G_UDP_ACK_TIMEOUT_US;

                    udp_response_authenticated = false;

                    ack_len = 0U;
                    response_len = 0U;
                    config_len = 0U;

                    receive_status =
                        iv_g_udp_receive_authenticated_response(
                            experimental_udp_fd,
                            &plane,
                            udp_deadline_us,
                            ack,
                            sizeof(ack),
                            &ack_len,
                            response,
                            sizeof(response),
                            &response_len,
                            config_plaintext,
                            sizeof(config_plaintext),
                            &config_len,
                            &udp_authenticated_status
                        );

                    udp_response_authenticated =
                        receive_status == 0;

                } else

#endif
                {
                    receive_status =
                        receive_binary_frame_retryable(
                            ack,
                            sizeof(ack),
                            &ack_len
                        );
                }

                iv_g_operation_measurement_end(
                    &ack_rx_measurement,
                    is_control_report
                        ? "CONTROL_ACK_RECEPTION"
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
                        : "APPLICATION_UDP_AUTHENTICATED_RESPONSE",
#else
                        : "APPLICATION_ACK_RECEPTION",
#endif
                    receive_status
                );

                if (receive_status == 0) {
                    ack_received = 1;
                    break;
                }

                if (receive_status < 0) {
                    ESP_LOGW(TAG,
                             "ACK reception failed after partial frame or connection error");
                    goto cleanup;
                }

                if (is_control_report) {

                    ESP_LOGE(TAG,
                             "CONTROL ACK timeout; authenticated "
                             "reconciliation required");

                    goto cleanup;
                }

                if (retry == IV_A_RMAX) {

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
                    if (!is_control_report) {

                        udp_transaction_abandoned = true;

                        ESP_LOGW(
                            TAG,
                            "Application delivery unconfirmed: "
                            "retransmission budget exhausted"
                        );

                        break;
                    }
#endif

                    ESP_LOGE(TAG,
                             "ACK timeout: maximum retransmissions reached");
                    goto cleanup;
                }

                {
                    const uint8_t *retry_packet = NULL;
                    size_t retry_packet_len = 0U;

                    if (iv_a_data_plane_get_retry(
                            &plane,
                            &retry_packet,
                            &retry_packet_len) != 0 ||
                        retry_packet == NULL ||
                        retry_packet_len == 0U) {
                        ESP_LOGE(TAG,
                                 "Could not obtain retained telemetry for retry");
                        goto cleanup;
                    }

                    ESP_LOGW(TAG,
                             "ACK timeout; retransmitting identical packet (%u/%u)",
                             retry + 1U, (unsigned int)IV_A_RMAX);

                    /*
                     * CONTROL transactions cannot reach this
                     * branch. Retransmissions retain the original
                     * application packet and sequence.
                     */
                    if (
                        application_retry_attempt_total ==
                            UINT64_MAX ||
                        application_retry_completed_total ==
                            UINT64_MAX
                    ) {

                        ESP_LOGE(
                            TAG,
                            "Application retry counter exhausted"
                        );

                        goto cleanup;
                    }

                    application_retry_attempt_total++;

                    iv_g_operation_measurement_t retry_measurement = {0};

                    iv_g_operation_measurement_begin(
                        &retry_measurement
                    );

                    const int retry_result =
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
                        iv_g_udp_send_application_frame(
                            experimental_udp_fd,
                            retry_packet,
                            retry_packet_len
                        );
#else
                        send_binary_frame(
                            retry_packet,
                            retry_packet_len
                        );
#endif

                    iv_g_operation_measurement_end(
                        &retry_measurement,
                        "PACKET_RETRANSMISSION",
                        retry_result
                    );

                    if (retry_result != 0) {
                        ESP_LOGW(TAG,
                                 "Telemetry retransmission failed");
                        goto cleanup;
                    }

                    application_retry_completed_total++;
                }
            }

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

            if (udp_transaction_abandoned) {

                if (!plane.initialized ||
                    !plane.awaiting_ack ||
                    !plane.retransmission.pending ||
                    plane.operational_state !=
                        &iv_a_operational_state ||
                    !iv_a_operational_state.initialized) {

                    goto cleanup;
                }

                /*
                 * Retire the protected packet without
                 * rolling back its reserved sequence.
                 * Delivery remains unconfirmed.
                 */
                iv_a_retransmission_init(
                    &plane.retransmission
                );

                plane.awaiting_ack = false;

                mbedtls_platform_zeroize(
                    packet, sizeof(packet));

                mbedtls_platform_zeroize(
                    ack, sizeof(ack));

                mbedtls_platform_zeroize(
                    response, sizeof(response));

                mbedtls_platform_zeroize(
                    config_plaintext,
                    sizeof(config_plaintext));

                mbedtls_platform_zeroize(
                    config_body, sizeof(config_body));

                mbedtls_platform_zeroize(
                    report, sizeof(report));

                packet_len = 0U;
                ack_len = 0U;
                response_len = 0U;
                config_len = 0U;

                /*
                 * Obtain a fresh authenticated controller
                 * configuration before further application
                 * admission.
                 */
                runtime_config_ready = false;
                next_control_deadline_us = 0;

                ESP_LOGW(
                    TAG,
                    "IV_E_APPLICATION_DELIVERY_UNCONFIRMED: "
                    "sequence=%" PRIu64 ", "
                    "epoch=%" PRIu64 ", "
                    "maximum_retries=%u",
                    plane.pending_context.sequence,
                    plane.pending_context.epoch,
                    (unsigned int)IV_A_RMAX
                );

                continue;
            }

#endif

            if (!ack_received) {
                goto cleanup;
            }
        }

        int ack_auth_result = -1;

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (!is_control_report) {

            if (!udp_response_authenticated ||
                !plane.initialized ||
                !plane.awaiting_ack ||
                !plane.retransmission.pending ||
                plane.operational_state !=
                    &iv_a_operational_state ||
                !iv_a_operational_state.initialized ||
                ack_len != IV_A_ACK_MAX_SIZE) {

                ESP_LOGE(
                    TAG,
                    "Invalid authenticated UDP completion state"
                );

                goto cleanup;
            }

            ack_status = udp_authenticated_status;

            /*
             * Both response components have already been
             * authenticated against the pending context.
             * Retire the retained retransmission transaction.
             */

            iv_a_retransmission_acknowledged(
                &plane.retransmission
            );

            plane.awaiting_ack = false;

            ack_auth_result = 0;

        } else

#endif
        {
            iv_g_operation_measurement_t
                ack_auth_measurement = {0};

            iv_g_operation_measurement_begin(
                &ack_auth_measurement
            );

            ack_auth_result =
                iv_a_data_plane_accept_ack(
                    &plane, ack, ack_len, &ack_status
                );

            iv_g_operation_measurement_end(
                &ack_auth_measurement,
                is_control_report
                    ? "CONTROL_ACK_AUTHENTICATION"
                    : "APPLICATION_ACK_AUTHENTICATION",
                ack_auth_result
            );
        }

        if (ack_auth_result != 0) {
            ESP_LOGE(TAG, "Telemetry ACK authentication failed");
            goto cleanup;
        }

        /*
         * IV-G: count application ACK outcomes only after
         * cryptographic authentication.
         *
         * CONTROL acknowledgments are excluded.
         * An authenticated non-OK status does not establish
         * successful application acceptance.
         */
        if (!is_control_report) {

            if (ack_status == IV_A_ACK_STATUS_OK) {

                if (
                    application_ack_success_total ==
                        UINT64_MAX
                ) {
                    ESP_LOGE(
                        TAG,
                        "Application successful ACK counter exhausted"
                    );
                    goto cleanup;
                }

                application_ack_success_total++;

            } else {

                if (
                    application_ack_rejected_total ==
                        UINT64_MAX
                ) {
                    ESP_LOGE(
                        TAG,
                        "Application non-OK ACK counter exhausted"
                    );
                    goto cleanup;
                }

                application_ack_rejected_total++;
            }
        }

        /*
         * IV-G: authenticated application key-expiry rejection.
         *
         * The server has authenticated the APPLICATION packet
         * but rejected its acceptance because the authoritative
         * operational-key lifetime has expired.
         *
         * KEY_EXPIRED completes the rejected transaction.
         * No separate configuration frame follows this ACK.
         */
        if (ack_status == IV_A_ACK_STATUS_KEY_EXPIRED ||
            ack_status == IV_A_ACK_STATUS_CONFIG_EXPIRED) {

            const bool operational_key_expired =
                ack_status == IV_A_ACK_STATUS_KEY_EXPIRED;

            /*
             * KEY_EXPIRED and CONFIG_EXPIRED are defined
             * exclusively for APPLICATION admission rejection.
             *
             * A CONTROL rejection with this status is an
             * unexpected protocol condition.
             */
            if (is_control_report ||
                initial_control_exchange ||
                !initial_configuration_completed ||
                !plane.initialized ||
                plane.awaiting_ack ||
                plane.retransmission.pending ||
                plane.operational_state !=
                    &iv_a_operational_state ||
                !runtime_application_sync_ready() ||
                sock_fd < 0) {

                ESP_LOGE(TAG,
                         "Invalid authenticated expiration ACK "
                         "transaction state");

                goto cleanup;
            }

            const int64_t rejected_at_us =
                esp_timer_get_time();

            if (rejected_at_us <= 0 ||
                rejected_at_us < observation_time_us) {

                ESP_LOGE(TAG,
                         "Invalid expiration ACK observation time");

                goto cleanup;
            }

            /*
             * An authenticated server rejection is authoritative.
             *
             * Prevent further APPLICATION admission even if
             * the previous local lifetime estimate had not
             * yet expired.
             *
             * Preserve the existing initial-configuration
             * completion state so the next CONTROL exchange
             * can authorize forward key evolution.
             */
            runtime_config_ready = false;

            /*
             * Preserve the previous configuration deadline
             * as a conservative same-interval authorization
             * bound.
             *
             * Configuration readiness is false, so further
             * APPLICATION admission remains prohibited.
             */

            /*
             * Configuration expiration does not imply key
             * expiration and must not reset or extend the
             * operational-key lifetime.
             *
             * Only KEY_EXPIRED authorizes tightening the
             * local key deadline to the rejection time.
             */
            if (operational_key_expired) {

                if (next_key_update_deadline_us <= 0 ||
                    rejected_at_us <
                        next_key_update_deadline_us) {

                    next_key_update_deadline_us =
                        rejected_at_us;
                }
            }

            /*
             * The application sequence was already consumed
             * by the data-plane protection operation.
             *
             * Do not restore, decrement or reuse it.
             *
             * The authenticated ACK handler has already
             * cleared the retained retransmission transaction.
             */
            ESP_LOGW(TAG,
                     "Authenticated %s ACK received; "
                     "APPLICATION rejected; "
                     "epoch=%llu; sequence=%llu; "
                     "authenticated CONTROL required",
                     operational_key_expired
                         ? "KEY_EXPIRED"
                         : "CONFIG_EXPIRED",
                     (unsigned long long)
                         plane.pending_context.epoch,
                     (unsigned long long)
                         plane.pending_context.sequence);

            /*
             * Retire the completed transaction context without
             * clearing the operational keys or next sequence.
             */
            mbedtls_platform_zeroize(
                &plane.pending_context,
                sizeof(plane.pending_context));

            mbedtls_platform_zeroize(
                packet, sizeof(packet));

            mbedtls_platform_zeroize(
                ack, sizeof(ack));

            mbedtls_platform_zeroize(
                response, sizeof(response));

            mbedtls_platform_zeroize(
                config_plaintext,
                sizeof(config_plaintext));

            mbedtls_platform_zeroize(
                config_body, sizeof(config_body));

            mbedtls_platform_zeroize(
                report, sizeof(report));

            packet_len = 0U;
            ack_len = 0U;
            response_len = 0U;
            config_len = 0U;

            ack_status = IV_A_ACK_STATUS_REJECTED;

            /*
             * Do not receive a configuration frame.
             * Do not retransmit the rejected APPLICATION.
             * Do not advance the epoch independently.
             *
             * The next loop iteration enters the existing
             * authenticated CONTROL coordination path.
             */
            continue;
        }

        if (ack_status != IV_A_ACK_STATUS_OK) {
            ESP_LOGE(TAG, "Server rejected telemetry; ACK status=%u",
                     (unsigned int)ack_status);
            goto cleanup;
        }

        /*
         * The ACK is now authenticated. Receive the separate encrypted
         * configuration packet using the same epoch and sequence, but
         * the reverse direction.
         */
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (!is_control_report) {

            if (!udp_response_authenticated ||
                ack_status != IV_A_ACK_STATUS_OK ||
                response_len == 0U ||
                config_len == 0U) {

                ESP_LOGE(
                    TAG,
                    "Missing authenticated UDP configuration"
                );

                goto cleanup;
            }

            /*
             * Configuration plaintext was authenticated
             * by the UDP response receiver.
             *
             * Continue through the common configuration
             * validation and application procedure.
             */

        } else

#endif
        {
            iv_g_operation_measurement_t config_rx_measurement = {0};

            iv_g_operation_measurement_begin(
                &config_rx_measurement
            );

            const int config_rx_result =
                receive_binary_frame(
                    response, sizeof(response), &response_len
                );

            iv_g_operation_measurement_end(
                &config_rx_measurement,
                "CONFIGURATION_RECEPTION",
                config_rx_result
            );

            if (config_rx_result != 0) {
                ESP_LOGW(TAG, "Configuration frame reception failed");
                goto cleanup;
            }

            iv_a_packet_context_t config_context = plane.pending_context;
            config_context.direction = 1U;

            iv_g_operation_measurement_t config_auth_measurement = {0};

            iv_g_operation_measurement_begin(
                &config_auth_measurement
            );

            const int config_auth_result =
                iv_a_secure_packet_decrypt(
                    iv_a_operational_state.epoch_keys.k_aead,
                    iv_a_operational_state.epoch_keys.k_enc_nonce,
                    &config_context,
                    response,
                    response_len,
                    config_plaintext,
                    sizeof(config_plaintext) - 1U,
                    &config_len
                );

            iv_g_operation_measurement_end(
                &config_auth_measurement,
                "CONFIGURATION_DECRYPTION",
                config_auth_result
            );

            if (config_auth_result != 0) {
                ESP_LOGE(TAG, "Runtime configuration authentication failed");
                goto cleanup;
            }

        }

        if (config_len == 0U ||
            config_len > IV_A_RUNTIME_CONFIG_MAX_BODY_LEN ||
            memchr(config_plaintext, '\0', config_len) != NULL) {
            ESP_LOGE(TAG, "Runtime configuration length is invalid");
            goto cleanup;
        }

        config_plaintext[config_len] = '\0';
        memcpy(config_body, config_plaintext, config_len + 1U);

        int config_result;

        if (strcmp(
                config_body,
                IV_G_REFRESH_REQUIRED_BODY) == 0) {

            if (!is_control_report) {
                ESP_LOGE(TAG,
                         "Unexpected CONTROL refresh response "
                         "for APPLICATION report");
                goto cleanup;
            }

            /*
             * The authenticated observation was rejected
             * for freshness, not cryptographic integrity.
             *
             * Preserve the current epoch, synchronization
             * state, runtime profile and interval high-water.
             *
             * Invalidate application admission immediately.
             */
            runtime_config_ready = false;

            /*
             * A rejected CONTROL observation does not
             * establish a new controller interval or
             * authorize extension of the previous profile.
             *
             * Retain the historical configuration and key
             * deadlines while application admission remains
             * disabled.
             */

            config_result = 1;

            ESP_LOGW(TAG,
                     "Authenticated CONTROL observation expired; "
                     "fresh observation required");

        } else {

            config_result = apply_config(
                config_body,
                observation_time_us,
                is_control_report,
                initial_control_exchange,
                initial_configuration_completed,
                &last_applied_interval_id,
                &last_valid_profile_interval_id,
                &next_control_deadline_us,
                &next_key_update_deadline_us);
        }
        const bool control_refresh_required_response =
            strcmp(
                config_body,
                IV_G_REFRESH_REQUIRED_BODY
            ) == 0;

        if (config_result < 0) {
            ESP_LOGE(TAG, "Authenticated runtime configuration is invalid");
            goto cleanup;
        }

        if (!runtime_application_sync_ready()) {
            ESP_LOGE(TAG,
                     "Configuration did not preserve synchronization readiness");
            goto cleanup;
        }

        const int64_t completed_us =
            esp_timer_get_time();
        if (completed_us < observation_time_us) {
            goto cleanup;
        }
        runtime_config_ready = (
            config_result == 0 &&
            completed_us < next_control_deadline_us &&
            next_key_update_deadline_us > 0
        );
        if (runtime_config_ready) {

            consecutive_control_refreshes = 0U;
            consecutive_boundary_refreshes = 0U;

            initial_configuration_completed = true;
            if (initial_control_exchange) {
                ESP_LOGI(TAG,
                         "Initial authenticated controller "
                         "configuration applied");
            } else if (is_control_report) {
                ESP_LOGI(TAG,
                         "Periodic authenticated controller "
                         "configuration applied");
            } else {
                ESP_LOGI(TAG,
                         "Application acknowledged; "
                         "controller configuration refreshed");
            }
            ESP_LOGD(TAG,
                     "Controller interval=%llu; "
                     "remaining validity=%lld us",
                     (unsigned long long)
                         last_applied_interval_id,
                     (long long)(
                         next_control_deadline_us -
                         completed_us));
        } else {
            /*
             * An expired response cannot authorize application
             * admission. Request a fresh control configuration
             * on the next iteration.
             *
             * Any authenticated epoch transition has already
             * been processed by the configuration handler.
             */
            ESP_LOGW(TAG,
                     "Controller configuration unavailable; "
                     "refresh required");
        }
        /*
         * Distinguish a committed epoch transition from
         * a CONTROL response that retains the existing key.
         */
        if (
            iv_a_operational_state.epoch !=
                report_start_epoch
        ) {
            consecutive_key_refreshes = 0U;

            ESP_LOGI(
                TAG,
                "Key-refresh accounting reset after "
                "authenticated epoch transition"
            );

        } else if (key_deadline_triggered) {

            if (
                consecutive_key_refreshes >=
                    IV_G_MAX_KEY_REFRESH_ATTEMPTS
            ) {
                goto cleanup;
            }

            consecutive_key_refreshes++;

            ESP_LOGW(
                TAG,
                "Key-deadline CONTROL retained epoch=%" PRIu64
                ", refresh attempts=%u/%u",
                report_start_epoch,
                consecutive_key_refreshes,
                (unsigned int)
                    IV_G_MAX_KEY_REFRESH_ATTEMPTS
            );
        }

        mbedtls_platform_zeroize(packet, sizeof(packet));
        mbedtls_platform_zeroize(ack, sizeof(ack));
        mbedtls_platform_zeroize(response, sizeof(response));
        mbedtls_platform_zeroize(config_plaintext,
                                 sizeof(config_plaintext));
        mbedtls_platform_zeroize(config_body, sizeof(config_body));
        mbedtls_platform_zeroize(report, sizeof(report));

        /*
         * A conservative local deadline may precede the
         * authoritative controller deadline.
         *
         * Avoid a tight CONTROL request loop while preserving
         * the prohibition on new application transmission
         * under an expired authenticated schedule.
         */
        if (
            key_deadline_triggered &&
            iv_a_operational_state.epoch ==
                report_start_epoch
        ) {
            TickType_t key_refresh_ticks =
                pdMS_TO_TICKS(
                    IV_G_KEY_REFRESH_RETRY_MS);

            if (key_refresh_ticks == 0U) {
                key_refresh_ticks = 1U;
            }

            vTaskDelay(key_refresh_ticks);
        }

        if (!runtime_config_ready) {

            if (is_control_report) {

                /*
                 * An authenticated expired configuration
                 * belonging to the previously established
                 * interval can result from conservative
                 * local deadline estimation.
                 *
                 * Application admission remains disabled.
                 *
                 * REFRESH_REQUIRED responses are excluded
                 * because they do not establish a profile.
                 */

                const bool expected_interval_boundary_wait =
                    config_result == 1 &&
                    initial_configuration_completed &&
                    !initial_control_exchange &&
                    last_valid_profile_interval_id != 0U &&
                    last_applied_interval_id ==
                        last_valid_profile_interval_id &&
                    next_control_deadline_us > 0 &&
                    completed_us >=
                        next_control_deadline_us &&
                    !control_refresh_required_response;

                if (expected_interval_boundary_wait) {

                    consecutive_boundary_refreshes++;

                    ESP_LOGW(
                        TAG,
                        "Waiting for controller interval "
                        "boundary: %u/%u",
                        consecutive_boundary_refreshes,
                        (unsigned int)
                            IV_G_MAX_INTERVAL_BOUNDARY_REFRESHES
                    );

                    if (consecutive_boundary_refreshes >=
                        IV_G_MAX_INTERVAL_BOUNDARY_REFRESHES) {

                        ESP_LOGW(
                            TAG,
                            "Controller interval-boundary "
                            "refresh limit reached"
                        );

                        goto cleanup;
                    }

                } else {

                    consecutive_control_refreshes++;

                    ESP_LOGW(
                        TAG,
                        "Consecutive CONTROL refreshes: %u/%u",
                        consecutive_control_refreshes,
                        (unsigned int)
                            IV_G_MAX_CONSECUTIVE_REFRESHES
                    );

                    if (consecutive_control_refreshes >=
                        IV_G_MAX_CONSECUTIVE_REFRESHES) {

                        ESP_LOGW(
                            TAG,
                            "CONTROL refresh limit reached; "
                            "closing current transport connection"
                        );

                        goto cleanup;
                    }
                }
            }

            TickType_t refresh_ticks =
                pdMS_TO_TICKS(
                    IV_G_CONFIG_REFRESH_RETRY_MS);
            if (refresh_ticks == 0U) {
                refresh_ticks = 1U;
            }
            vTaskDelay(refresh_ticks);
        }
        /*
         * The next application transmission is scheduled by
         * wait_for_application_admission().
         *
         * No additional mode-dependent delay is required.
         */
    }

cleanup:

    if (result != 0
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)
        && result != IV_G_DATA_PLANE_EXPERIMENT_COMPLETE
#endif
    ) {
        iv_g_abort_control_stream();
    }

    /*
     * Capture cumulative transport outcomes before
     * connection-local coordination state is retired.
     *
     * Traffic counters themselves remain boot-local
     * and are not reset during reconnection.
     */
#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

    if (result == IV_G_DATA_PLANE_EXPERIMENT_COMPLETE) {

        const int64_t final_deadline_us =
            iv_g_experimental_deadline_us();

        const uint64_t expected_generated =
            (uint64_t)CONFIG_IV_G_EXPERIMENTAL_DURATION_S *
            (uint64_t)CONFIG_APP_OFFERED_LOAD_PPS;

        if (
            final_deadline_us <= 0 ||
            esp_timer_get_time() < final_deadline_us ||
            application_generated_total > expected_generated ||
            application_observed_arrival > expected_generated ||
            application_admitted_total >
                application_observed_arrival ||
            application_discarded_total !=
                application_observed_arrival -
                application_admitted_total ||
            application_tx_completed_total >
                application_tx_attempt_total ||
            application_tx_attempt_total >
                application_admitted_total
        ) {

            ESP_LOGE(
                TAG,
                "Experimental final traffic accounting invalid"
            );

            result = -1;

        } else {

            const uint64_t remaining_arrivals =
                expected_generated -
                application_observed_arrival;

            application_generated_total =
                expected_generated;

            application_discarded_total +=
                remaining_arrivals;

            application_observed_arrival =
                expected_generated;

#if IV_G_CONTROLLED_ENERGY_ENABLED
            ESP_LOGI(
                TAG,
                "IV_G_CONTROLLED_RESULT_IDENTITY: "
                "record_type=IV_E_EXPERIMENT_FINAL_ACCOUNTING, "
                "device_id=%s, "
                "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                "controlled_initial_energy_percent=%u, "
                "controlled_energy_mode=dynamic, "
                "controlled_energy_schedule=90:50:20, "
                "controlled_energy_stage_duration_s=300, "
                "controlled_energy_total_duration_s=900, "
#else
                "controlled_energy_percent=%u, "
#endif
                "energy_input_source=controlled, "
                "physical_energy_measurement_valid=0",
                CONFIG_DEVICE_ID,
                (uint64_t)(boot_counter),
                (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
            );
#endif

            ESP_LOGI(
                TAG,
                "IV_E_EXPERIMENT_FINAL_ACCOUNTING: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "source_start_us=%" PRId64 ", "
                "observation_end_us=%" PRId64 ", "
                "finalized_at_us=%" PRId64 ", "
                "duration_s=%u, "
                "generated=%" PRIu64 ", "
                "admitted=%" PRIu64 ", "
                "discarded=%" PRIu64 ", "
                "initial_tx_attempts=%" PRIu64 ", "
                "initial_tx_completed=%" PRIu64 ", "
                "retry_attempts=%" PRIu64 ", "
                "retry_completed=%" PRIu64 ", "
                "ack_ok=%" PRIu64 ", "
                "ack_non_ok=%" PRIu64 ", "
                "accounting_valid=1",
                CONFIG_DEVICE_ID,
                energy_run_id,
                application_source_start_us,
                final_deadline_us,
                esp_timer_get_time(),
                (unsigned int)
                    CONFIG_IV_G_EXPERIMENTAL_DURATION_S,
                application_generated_total,
                application_admitted_total,
                application_discarded_total,
                application_tx_attempt_total,
                application_tx_completed_total,
                application_retry_attempt_total,
                application_retry_completed_total,
                application_ack_success_total,
                application_ack_rejected_total
            );
        }
    }

#endif

    iv_g_publish_traffic_accounting(
        esp_timer_get_time(),
        true);

    runtime_config_ready = false;
    initial_configuration_completed = false;
    next_control_deadline_us = 0;
    next_key_update_deadline_us = 0;
    consecutive_key_refreshes = 0U;
    consecutive_boundary_refreshes = 0U;
    last_applied_interval_id = 0U;
    last_valid_profile_interval_id = 0U;

    /*
     * Termination of the authenticated application exchange
     * invalidates synchronization readiness for this connection.
     *
     * A subsequent application exchange requires authenticated
     * session reconciliation before traffic can resume.
     */
    set_runtime_sync_state(
        IV_G_SYNC_UNSYNC,
        "authenticated application data plane terminated");

    /*
     * Energy monitoring and periodic persistence continue
     * independently when the application data plane exits.
     */
    iv_a_data_plane_clear(&plane);
    mbedtls_platform_zeroize(packet, sizeof(packet));
    mbedtls_platform_zeroize(ack, sizeof(ack));
    mbedtls_platform_zeroize(response, sizeof(response));
    mbedtls_platform_zeroize(config_plaintext, sizeof(config_plaintext));
    mbedtls_platform_zeroize(config_body, sizeof(config_body));
    mbedtls_platform_zeroize(report, sizeof(report));
    return result;
}


/*
 * Reconcile interrupted IV-A and IV-E transactions after reboot.
 *
 * REQUEST_PENDING:
 * Validate the persistent request and require authenticated renewal.
 *
 * RESPONSE_AUTHENTICATED:
 * Finish the authenticated transaction before authenticated renewal.
 *
 * Returns 1 when authenticated IV-A session establishment is required.
 * Returns -1 on invalid persistent state or failed recovery.
 *
 * Never activates previous-session operational traffic.
 */
static int restore_iv_e_reboot_state(void)
{
    iv_a_bootstrap_record_t bootstrap = {0};
    iv_a_pending_rekey_t pending = {0};
    iv_a_master_keys_t master_keys = {0};
    iv_a_rekey_transaction_t transaction = {0};
    iv_a_rekey_state_adapter_t adapter = {0};
    iv_a_rekey_transaction_callbacks_t callbacks = {0};
    bool adapter_initialized = false;
    bool operational_state_initialized = false;
    bool master_keys_initialized = false;
    int result = -1;

    /*
     * Reconcile authenticated registration completion before
     * loading any pending session or previous IV-E journal.
     */
    uint64_t session_due_counter = 0U;

    esp_err_t session_due_status =
        iv_a_load_session_due(&session_due_counter);

    if (session_due_status != ESP_OK &&
        session_due_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG,
                 "IV-A transition reconciliation failed: %s",
                 esp_err_to_name(session_due_status));
        goto cleanup;
    }

    /*
     * If the replacement bootstrap is already durable,
     * finish interrupted cleanup before examining old journals.
     */
    if (session_due_status == ESP_OK) {
        esp_err_t cleanup_status =
            iv_a_resume_bootstrap_cleanup(
                device_key,
                CONFIG_DEVICE_ID,
                CONFIG_CENTER_ID);

        if (cleanup_status == ESP_OK) {
            ESP_LOGI(TAG,
                     "Interrupted authenticated bootstrap cleanup completed");

            session_due_counter = 0U;

            session_due_status =
                iv_a_load_session_due(&session_due_counter);

            if (session_due_status != ESP_ERR_NVS_NOT_FOUND) {
                ESP_LOGE(TAG,
                         "Completed bootstrap retains invalid transition marker");
                goto cleanup;
            }

        } else if (cleanup_status != ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGE(TAG,
                     "Authenticated bootstrap cleanup failed: %s",
                     esp_err_to_name(cleanup_status));
            goto cleanup;
        }
    }

    /*
     * Validate the pending IV-A session only after persistent
     * counter reconciliation and bootstrap cleanup recovery.
     */
    iv_a_pending_session_t pending_session = {0};

    esp_err_t pending_session_status =
        iv_a_load_pending_session(&pending_session);

    if (pending_session_status != ESP_OK &&
        pending_session_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG,
                 "Pending IV-A session is invalid: %s",
                 esp_err_to_name(pending_session_status));

        mbedtls_platform_zeroize(
            &pending_session, sizeof(pending_session));

        goto cleanup;
    }

    if (pending_session_status == ESP_OK &&
        (session_due_status != ESP_OK ||
         pending_session.device_session_counter !=
             session_due_counter)) {

        ESP_LOGE(TAG,
                 "Pending IV-A session counter mismatch");

        mbedtls_platform_zeroize(
            &pending_session, sizeof(pending_session));

        goto cleanup;
    }

    mbedtls_platform_zeroize(
        &pending_session, sizeof(pending_session));

    /*
     * A durable session_due marker represents authenticated
     * registration completion.
     *
     * Any previous IV-E journal remains persistent until the
     * replacement authenticated bootstrap is committed.
     * Never restore previous-session operational state here.
     */
    if (session_due_status == ESP_OK) {
        ESP_LOGI(TAG,
                 "Resuming authenticated IV-A session renewal");

        result = 1;
        goto cleanup;
    }

    /*
     * No authenticated renewal is pending. Inspect the IV-E
     * journal under the original committed session binding.
     */
    esp_err_t pending_status =
        iv_a_load_pending_rekey(&pending);

    if (pending_status != ESP_OK &&
        pending_status != ESP_ERR_NVS_NOT_FOUND) {

        ESP_LOGE(TAG,
                 "IV-E pending journal read failed: %s",
                 esp_err_to_name(pending_status));

        goto cleanup;
    }

    esp_err_t bootstrap_status = iv_a_load_bootstrap(
        &bootstrap, device_key, CONFIG_DEVICE_ID, CONFIG_CENTER_ID);

    if (bootstrap_status == ESP_ERR_NVS_NOT_FOUND) {
        if (pending_status == ESP_OK) {
            ESP_LOGE(TAG,
                     "IV-E journal exists without committed bootstrap; refusing fresh session");
            goto cleanup;
        }
        result = 1;
        goto cleanup;
    }
    if (bootstrap_status != ESP_OK) {
        ESP_LOGE(TAG, "Committed bootstrap load failed: %s",
                 esp_err_to_name(bootstrap_status));
        goto cleanup;
    }

    /*
     * Only the two supported persistent IV-E transaction
     * phases may enter reboot recovery.
     */
    if (pending_status == ESP_OK &&
        pending.phase != IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING &&
        pending.phase != IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {

        ESP_LOGE(TAG,
                 "Unsupported IV-E pending transaction phase");

        goto cleanup;
    }

    if (iv_a_derive_master_keys(
            device_key, CONFIG_DEVICE_ID, &master_keys) != 0) {

        ESP_LOGE(TAG,
                 "IV-A master-key derivation failed during recovery");

        goto cleanup;
    }

    master_keys_initialized = true;

    /*
     * REQUEST_PENDING means that no authenticated response
     * has been durably accepted by the device.
     *
     * Validate the exact persistent request under the original
     * authenticated session binding before allowing renewal.
     *
     * The previous live DRBG/key-manager state is unavailable.
     * Therefore, do not reactivate the previous session or
     * assume that the controller did not process the request.
     */
    if (pending_status == ESP_OK &&
        pending.phase == IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {

        if (iv_a_rekey_transaction_restore(
                &transaction,
                master_keys.k_rekey,
                bootstrap.session_binding_token,
                CONFIG_DEVICE_ID) != 0 ||

            transaction.journal_phase !=
                IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {

            ESP_LOGE(TAG,
                     "Persistent IV-E request validation failed");

            goto cleanup;
        }

        /*
         * Retain the authenticated pending request and all
         * monotonic counters.
         *
         * The journal is retired only after a replacement
         * authenticated IV-A bootstrap becomes durable.
         */
        ESP_LOGW(TAG,
                 "Validated interrupted IV-E request %llu; "
                 "requiring fresh authenticated IV-A session",
                 (unsigned long long)pending.device_counter);

        result = 1;
        goto cleanup;
    }


    if (pending_status == ESP_OK) {
        /* Reconstruct the old state before staging the replacement. */
        if (iv_a_operational_state_initialize(
                &iv_a_operational_state,
                bootstrap.bootstrap_seed,
                bootstrap.session_binding_token,
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID,
                pending.whitening_probability) != 0) {
            ESP_LOGE(TAG, "Pre-rekey operational-state reconstruction failed");
            goto cleanup;
        }
        operational_state_initialized = true;

        if (iv_a_rekey_transaction_restore(
                &transaction, master_keys.k_rekey,
                bootstrap.session_binding_token, CONFIG_DEVICE_ID) != 0 ||
            transaction.journal_phase !=
                IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
            ESP_LOGE(TAG, "Authenticated IV-E transaction restoration failed");
            goto cleanup;
        }

        if (iv_a_rekey_state_adapter_init(
                &adapter, &iv_a_operational_state,
                bootstrap.session_binding_token,
                CONFIG_DEVICE_ID, CONFIG_CENTER_ID,
                transaction.whitening_probability) != 0) {
            ESP_LOGE(TAG, "IV-E state adapter initialization failed");
            goto cleanup;
        }
        adapter_initialized = true;
        iv_a_rekey_state_adapter_get_callbacks(&adapter, &callbacks);

        if (iv_a_rekey_transaction_finish(
                &transaction, master_keys.k_rekey,
                device_key,
                CONFIG_CENTER_ID, NULL, 0U, &callbacks) != 0) {
            ESP_LOGE(TAG,
                     "Could not finish authenticated IV-E transaction; refusing traffic");
            goto cleanup;
        }

        ESP_LOGI(TAG, "Recovered and committed authenticated IV-E transaction");
    }

    /*
     * The bootstrap and IV-E checkpoint are persistent recovery material,
     * not a live IV-D generator/key-manager state.
     *
     * Any authenticated pending IV-E transaction has already been finished
     * above. Do not reconstruct the previous session at epoch zero.
     * Require a fresh authenticated IV-A session before application traffic.
     */
    result = 1;

cleanup:
    if (adapter_initialized) {
        iv_a_rekey_state_adapter_clear(&adapter);
    }
    if (master_keys_initialized) {
        iv_a_clear_master_keys(&master_keys);
    }
    if (result != 0 && operational_state_initialized) {
        iv_a_operational_state_clear(&iv_a_operational_state);
    }
    if (result != 0) {
        iv_a_bootstrap_ready = false;
        iv_a_operational_state_ready = false;
        mbedtls_platform_zeroize(iv_a_bootstrap_seed,
                                 sizeof(iv_a_bootstrap_seed));
        mbedtls_platform_zeroize(iv_a_session_binding_token,
                                 sizeof(iv_a_session_binding_token));
        mbedtls_platform_zeroize(iv_a_transcript_hash_value,
                                 sizeof(iv_a_transcript_hash_value));
    }

    mbedtls_platform_zeroize(&bootstrap, sizeof(bootstrap));
    mbedtls_platform_zeroize(&pending, sizeof(pending));
    mbedtls_platform_zeroize(&master_keys, sizeof(master_keys));
    mbedtls_platform_zeroize(&transaction, sizeof(transaction));
    mbedtls_platform_zeroize(&adapter, sizeof(adapter));
    mbedtls_platform_zeroize(&callbacks, sizeof(callbacks));
    return result;
}


/* Shared session cleanup for operational and experimental use. */
static void iv_g_cleanup_authenticated_session(void)
{
    set_runtime_sync_state(
        IV_G_SYNC_UNSYNC,
        "operational session invalidated");

    iv_a_clear_session_keys(&iv_a_session_keys);
    iv_a_session_keys_ready = false;
    active_mac_key = NULL;
    iv_a_recovery_state_ready = false;
    memset(&iv_a_recovery_state, 0,
           sizeof(iv_a_recovery_state));

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

    if (experimental_udp_fd >= 0) {
        close(experimental_udp_fd);
        experimental_udp_fd = -1;
    }

#endif

    if (sock_fd >= 0) {
        shutdown(sock_fd, SHUT_RDWR);
        close(sock_fd);
        sock_fd = -1;
    }

    iv_a_operational_state_clear(&iv_a_operational_state);
    iv_a_operational_state_ready = false;
    iv_a_bootstrap_ready = false;

    mbedtls_platform_zeroize(iv_a_bootstrap_seed,
                             sizeof(iv_a_bootstrap_seed));
    mbedtls_platform_zeroize(iv_a_session_binding_token,
                             sizeof(iv_a_session_binding_token));
    mbedtls_platform_zeroize(iv_a_transcript_hash_value,
                             sizeof(iv_a_transcript_hash_value));
}


/*
 * IV-A experimental eligibility.
 *
 * A resumed registration or session transaction must not
 * be counted as an independent fresh session execution.
 *
 * This function only reads persistent state.
 * It never erases pending transactions or resets counters.
 */
static int iv_g_check_fresh_session_eligibility(void)
{
    iv_a_pending_registration_t pending_registration = {0};
    iv_a_pending_session_t pending_session = {0};
    uint64_t due_counter = 0U;

    const esp_err_t registration_status =
        iv_a_load_pending_registration(
            &pending_registration
        );

    mbedtls_platform_zeroize(
        &pending_registration,
        sizeof(pending_registration)
    );

    if (registration_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(
            TAG,
            "IV-A fresh execution unavailable: "
            "pending registration status=%s",
            esp_err_to_name(registration_status)
        );

        return -1;
    }

    const esp_err_t session_status =
        iv_a_load_pending_session(
            &pending_session
        );

    mbedtls_platform_zeroize(
        &pending_session,
        sizeof(pending_session)
    );

    if (session_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(
            TAG,
            "IV-A fresh execution unavailable: "
            "pending session status=%s",
            esp_err_to_name(session_status)
        );

        return -1;
    }

    const esp_err_t due_status =
        iv_a_load_session_due(
            &due_counter
        );

    if (due_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(
            TAG,
            "IV-A fresh execution unavailable: "
            "session_due status=%s",
            esp_err_to_name(due_status)
        );

        return -1;
    }

    if (sock_fd >= 0 ||
        iv_a_session_keys_ready ||
        iv_a_bootstrap_ready ||
        iv_a_operational_state_ready ||
        iv_a_recovery_state_ready) {

        ESP_LOGW(
            TAG,
            "IV-A fresh execution unavailable: "
            "previous live session has not been cleared"
        );

        return -1;
    }

    return 0;
}


#if defined(CONFIG_IV_G_MODE_IV_A_BATCH)

/*
 * Experimental metadata only.
 * Cryptographic state remains owned by the existing protocol.
 */
typedef struct {
    uint64_t last_session_counter;
    uint32_t successful_executions;
    uint32_t batch_index;
    uint64_t batch_attempt_id;
} iv_g_live_session_batch_context_t;


/*
 * Execute one complete fresh authenticated IV-A transaction.
 *
 * The existing protocol performs all cryptographic operations
 * and persistent counter updates.
 */

/*
 * Idle reference for complete authenticated session measurement.
 *
 * Wi-Fi and INA219 acquisition remain active.
 * No registration, session establishment, application traffic
 * or cryptographic state evolution is performed.
 *
 * The shared batch engine controls the baseline duration.
 */
static int iv_g_live_session_baseline(
    void *context,
    uint32_t execution_index)
{
    (void)execution_index;

    if (context == NULL ||
        sock_fd >= 0 ||
        iv_a_session_keys_ready ||
        iv_a_bootstrap_ready ||
        iv_a_operational_state_ready ||
        iv_a_recovery_state_ready) {
        return -1;
    }

    return 0;
}


/*
 * Terminate a completed experimental TCP session orderly.
 *
 * The server observes EOF and enters its existing connection
 * cleanup procedure. The existing socket receive timeout
 * bounds the wait for server-side connection closure.
 */
static int iv_g_finish_experimental_connection(void)
{
    if (sock_fd < 0) {
        return -1;
    }

    if (shutdown(sock_fd, SHUT_WR) != 0) {
        ESP_LOGE(TAG,
                 "Experimental connection shutdown failed");

        return -1;
    }

    uint8_t unexpected_data = 0U;

    const int received =
        recv(sock_fd, &unexpected_data, 1U, 0);

    if (received != 0) {
        ESP_LOGE(
            TAG,
            "Experimental server closure not confirmed: recv=%d",
            received
        );

        return -1;
    }

    return 0;
}

static int iv_g_execute_fresh_session(
    void *context,
    uint32_t execution_index)
{
    iv_g_live_session_batch_context_t *batch =
        (iv_g_live_session_batch_context_t *)context;

    uint64_t session_counter = 0U;
    int result = -1;

    if (batch == NULL ||
        execution_index != batch->successful_executions) {
        return -1;
    }

    if (iv_g_check_fresh_session_eligibility() != 0) {
        return -1;
    }

    const uint32_t heap_caps =
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

    const size_t heap_total =
        heap_caps_get_total_size(heap_caps);

    const size_t heap_free_before =
        heap_caps_get_free_size(heap_caps);

    const size_t heap_min_before =
        heap_caps_get_minimum_free_size(heap_caps);

    if (connect_to_server() != 0) {
        goto cleanup;
    }

    if (perform_iv_a_registration(&session_counter) != 0) {
        goto cleanup;
    }

    if (session_counter == 0U ||
        session_counter <= batch->last_session_counter) {
        goto cleanup;
    }

    if (perform_iv_a_session_establishment(
            session_counter) != 0) {
        goto cleanup;
    }

    if (!iv_a_session_keys_ready ||
        !iv_a_bootstrap_ready ||
        !iv_a_operational_state_ready ||
        !iv_a_operational_state.initialized ||
        iv_a_operational_state.epoch != 0U) {
        goto cleanup;
    }

    /*
     * Confirm orderly connection termination before counting
     * this authenticated session as a completed execution.
     */
    if (iv_g_finish_experimental_connection() != 0) {
        goto cleanup;
    }

    result = 0;

cleanup:

    /*
     * Clear volatile session state without deleting persistent
     * counters, checkpoints or unfinished transactions.
     */
    iv_g_cleanup_authenticated_session();

    if (result == 0 &&
        iv_g_check_fresh_session_eligibility() != 0) {
        result = -1;
    }

    if (result == 0) {
        batch->last_session_counter = session_counter;
        batch->successful_executions++;
    }

    const size_t heap_free_after =
        heap_caps_get_free_size(heap_caps);

    const size_t heap_min_after =
        heap_caps_get_minimum_free_size(heap_caps);

    const bool heap_valid =
        heap_total > 0U &&
        heap_free_before <= heap_total &&
        heap_free_after <= heap_total &&
        heap_min_before <= heap_free_before &&
        heap_min_after <= heap_free_after &&
        heap_min_after <= heap_min_before;

    const size_t boot_peak_heap_upper_bound =
        heap_valid
            ? heap_total - heap_min_after
            : 0U;

    ESP_LOGI(
        TAG,
        "IV_G_LIVE_SESSION_EXECUTION: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "batch_attempt_id=%" PRIu64 ", "
        "batch_index=%" PRIu32 ", "
        "execution_index=%" PRIu32 ", "
        "session_counter=%" PRIu64 ", "
        "completed=%u, "
        "operation_result=%d, "
        "heap_total_bytes=%zu, "
        "heap_free_before_bytes=%zu, "
        "heap_free_after_bytes=%zu, "
        "heap_min_before_bytes=%zu, "
        "heap_min_after_bytes=%zu, "
        "boot_peak_heap_upper_bound_bytes=%zu, "
        "heap_measurement_valid=%u, "
        "isolated_operation_peak_valid=0",
        CONFIG_DEVICE_ID,
        energy_run_id,
        batch->batch_attempt_id,
        batch->batch_index,
        execution_index,
        session_counter,
        (unsigned)(result == 0),
        result,
        heap_total,
        heap_free_before,
        heap_free_after,
        heap_min_before,
        heap_min_after,
        boot_peak_heap_upper_bound,
        (unsigned)heap_valid
    );

    return result;
}

#endif


#if defined(CONFIG_IV_G_MODE_IV_A_BATCH)

/*
 * Execute the manuscript-defined IV-A physical energy campaign.
 * Each batch contains fresh authenticated session executions
 * followed by a duration-matched idle baseline.
 */

/*
 * Prepare either an active session batch or its idle baseline.
 * Preparation occurs outside the physical measurement window.
 */
static int iv_g_live_session_prepare(void *context)
{
    if (context == NULL) {
        return -1;
    }

    if (iv_g_check_fresh_session_eligibility() != 0) {
        return -1;
    }

    if (wifi_events == NULL ||
        (xEventGroupGetBits(wifi_events) &
         WIFI_CONNECTED_BIT) == 0U) {

        ESP_LOGE(TAG,
                 "IV-A batch preparation failed: Wi-Fi unavailable");

        return -1;
    }

    iv_g_batch_snapshot_t snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(&snapshot) != 0 ||
        !snapshot.valid ||
        snapshot.energy_run_id == 0U) {

        ESP_LOGE(TAG,
                 "IV-A batch preparation failed: invalid energy snapshot");

        return -1;
    }

    return 0;
}


/*
 * Release volatile protocol state after a measurement window.
 * Preserve experimental counters and persistent security state.
 */
static void iv_g_live_session_cleanup(void *context)
{
    (void)context;

    iv_g_cleanup_authenticated_session();
}

static int iv_g_run_live_session_batches(void)
{
    iv_g_live_session_batch_context_t context = {0};

    iv_g_batch_callbacks_t callbacks = {
        .context = &context,
        .prepare = iv_g_live_session_prepare,
        .execute = iv_g_execute_fresh_session,
        .baseline = iv_g_live_session_baseline,
        .cleanup = iv_g_live_session_cleanup,
    };

    uint32_t completed_batches = 0U;

    /*
     * Reconcile persistent cryptographic transactions before
     * opening any experimental measurement window.
     *
     * Reuse the existing protocol recovery implementation.
     * Never erase pending transactions or reset counters.
     */
    const int recovery_status =
        restore_iv_e_reboot_state();

    iv_g_cleanup_authenticated_session();

    if (recovery_status != 1) {
        ESP_LOGE(
            TAG,
            "IV-A experimental startup refused: "
            "persistent recovery status=%d",
            recovery_status
        );

        return -1;
    }

    /*
     * An unfinished IV-E request may remain durable after
     * local reconciliation. Complete its existing protocol
     * lifecycle outside the experimental campaign.
     */
    iv_a_pending_rekey_t pending_rekey = {0};

    const esp_err_t pending_rekey_status =
        iv_a_load_pending_rekey(&pending_rekey);

    mbedtls_platform_zeroize(
        &pending_rekey,
        sizeof(pending_rekey)
    );

    if (pending_rekey_status != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(
            TAG,
            "IV-A experimental startup refused: "
            "pending rekey status=%s",
            esp_err_to_name(pending_rekey_status)
        );

        return -1;
    }

    if (iv_g_check_fresh_session_eligibility() != 0) {
        ESP_LOGE(
            TAG,
            "IV-A experimental startup refused: "
            "unfinished authenticated transaction"
        );

        return -1;
    }

    ESP_LOGI(
        TAG,
        "IV-A experimental persistent-state reconciliation complete"
    );

    for (uint32_t batch_index = 0U;
         batch_index < IV_G_BATCH_REPETITIONS;
         ++batch_index) {

        context.successful_executions = 0U;
        context.batch_index = batch_index;
        context.batch_attempt_id =
            (uint64_t)batch_index + 1ULL;

        iv_g_batch_parameters_t parameters = {
            .operation =
                IV_G_BATCH_COMPLETE_SESSION_ESTABLISHMENT,
            .batch_index = batch_index,
            .requested_executions = IV_G_BATCH_EXECUTIONS,
            .payload_bytes = 0U,
            .whitening_probability = 0.0f,
            .recovery_depth = 0U,
            .nominal_window_us = IV_G_BATCH_NOMINAL_WINDOW_US,
        };

        iv_g_batch_result_t result = {0};

        const int batch_status =
            iv_g_batch_execute_pair(
                &parameters,
                &callbacks,
                iv_g_batch_read_energy_snapshot,
                &result
            );

        const int telemetry_status =
            iv_g_batch_emit_result(
                CONFIG_DEVICE_ID,
                energy_run_id,
                context.batch_attempt_id,
                IV_G_BATCH_CPU_FREQUENCY_MHZ,
                IV_G_BATCH_NOMINAL_SAMPLE_MS,
                &result
            );

        if (batch_status != 0 ||
            telemetry_status != 0 ||
            !result.valid ||
            context.successful_executions !=
                IV_G_BATCH_EXECUTIONS) {

            ESP_LOGE(
                TAG,
                "IV-A experimental batch failed: "
                "batch=%" PRIu32 ", "
                "completed=%" PRIu32,
                batch_index,
                context.successful_executions
            );

            iv_g_cleanup_authenticated_session();

            return -1;
        }

        completed_batches++;

        ESP_LOGI(
            TAG,
            "IV_G_LIVE_SESSION_BATCH_COMPLETE: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "batch_attempt_id=%" PRIu64 ", "
            "batch_index=%" PRIu32 ", "
            "completed_batches=%" PRIu32 ", "
            "completed_executions=%" PRIu32 ", "
            "nominal_protocol_compliant=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            context.batch_attempt_id,
            batch_index,
            completed_batches,
            context.successful_executions,
            (unsigned)result.nominal_protocol_compliant
        );
    }

    ESP_LOGI(
        TAG,
        "IV_G_LIVE_SESSION_CAMPAIGN_COMPLETE: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "completed_batches=%" PRIu32 ", "
        "executions_per_batch=%u",
        CONFIG_DEVICE_ID,
        energy_run_id,
        completed_batches,
        (unsigned)IV_G_BATCH_EXECUTIONS
    );

    return 0;
}

#endif


#if defined(CONFIG_IV_G_MODE_IV_B_BATCH)

typedef struct {
    iv_a_drbg_t drbg;

    uint8_t output[32];

    uint32_t completed_executions;
    uint64_t total_drbg_cycles;

} iv_g_drbg_batch_context_t;


/*
 * Prepare an isolated experimental DRBG instance.
 *
 * Fixed experimental inputs are never used as
 * operational session secrets.
 *
 * Initialization remains outside the measured
 * DRBG generation interval.
 */
static int iv_g_drbg_batch_prepare(void *context)
{
    iv_g_drbg_batch_context_t *batch =
        (iv_g_drbg_batch_context_t *)context;

    if (batch == NULL) {
        return -1;
    }

    uint8_t seed[32] = {0};
    uint8_t session_token[32] = {0};

    iv_a_operational_secrets_t secrets = {0};

    int result = -1;

    iv_a_drbg_clear(&batch->drbg);

    mbedtls_platform_zeroize(
        batch->output,
        sizeof(batch->output)
    );

    /*
     * Deterministic, non-operational calibration inputs.
     */
    for (size_t i = 0; i < sizeof(seed); ++i) {
        seed[i] = (uint8_t)(i + 1U);
        session_token[i] = (uint8_t)(0xA0U + i);
    }

    if (iv_a_derive_operational_secrets(
            seed,
            session_token,
            CONFIG_DEVICE_ID,
            &secrets) != 0) {
        goto cleanup;
    }

    if (iv_a_drbg_instantiate(
            &batch->drbg,
            seed,
            secrets.n_drbg,
            secrets.pers_i,
            sizeof(secrets.pers_i)) != 0) {
        goto cleanup;
    }

    result = 0;

cleanup:

    iv_a_operational_secrets_clear(&secrets);

    mbedtls_platform_zeroize(
        seed,
        sizeof(seed)
    );

    mbedtls_platform_zeroize(
        session_token,
        sizeof(session_token)
    );

    if (result != 0) {
        iv_a_drbg_clear(&batch->drbg);
    }

    return result;
}


/*
 * Execute one operationally equivalent
 * 32-byte HMAC-DRBG generation.
 */
static int iv_g_drbg_batch_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_drbg_batch_context_t *batch =
        (iv_g_drbg_batch_context_t *)context;

    if (batch == NULL ||
        !batch->drbg.initialized ||
        execution_index != batch->completed_executions ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {
        return -1;
    }

    iv_g_cycle_stamp_t stamp;

    iv_g_cycle_begin(&stamp);

    const int result = iv_a_drbg_generate(
        &batch->drbg,
        batch->output,
        sizeof(batch->output),
        NULL,
        0U
    );

    const iv_g_cycle_result_t cycles =
        iv_g_cycle_end(&stamp);

    if (result != 0 ||
        !iv_g_cycle_result_valid(&cycles) ||
        cycles.cycles <= 0) {
        return -1;
    }

    const uint64_t observed_cycles =
        (uint64_t)cycles.cycles;

    if (UINT64_MAX - batch->total_drbg_cycles <
            observed_cycles) {
        return -1;
    }

    batch->total_drbg_cycles += observed_cycles;
    batch->completed_executions++;

    return 0;
}


/*
 * Idle baseline: no cryptographic generation.
 */
static int iv_g_drbg_batch_baseline(
    void *context,
    uint32_t execution_index)
{
    const iv_g_drbg_batch_context_t *batch =
        (const iv_g_drbg_batch_context_t *)context;

    if (batch == NULL ||
        !batch->drbg.initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {
        return -1;
    }

    return 0;
}


/*
 * Clear experimental cryptographic state while
 * preserving the accumulated measurement counters.
 */
static void iv_g_drbg_batch_cleanup(void *context)
{
    iv_g_drbg_batch_context_t *batch =
        (iv_g_drbg_batch_context_t *)context;

    if (batch == NULL) {
        return;
    }

    iv_a_drbg_clear(&batch->drbg);

    mbedtls_platform_zeroize(
        batch->output,
        sizeof(batch->output)
    );
}


/*
 * IV-B: Physical energy calibration of the
 * operational 32-byte HMAC-DRBG generation.
 */
static int iv_g_run_drbg_batches(void)
{
    iv_g_drbg_batch_context_t batch = {0};

    const iv_g_batch_callbacks_t callbacks = {
        .context = &batch,
        .prepare = iv_g_drbg_batch_prepare,
        .execute = iv_g_drbg_batch_execute,
        .baseline = iv_g_drbg_batch_baseline,
        .cleanup = iv_g_drbg_batch_cleanup
    };

    iv_g_batch_snapshot_t initial_snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(
            &initial_snapshot) != 0 ||
        !initial_snapshot.valid ||
        initial_snapshot.energy_run_id != energy_run_id) {
        return -1;
    }

    ESP_LOGI(
        TAG,
        "IV_G_DRBG_CAMPAIGN_START: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "batches=%u, "
        "executions_per_batch=%u, "
        "output_bytes=%u",
        CONFIG_DEVICE_ID,
        energy_run_id,
        (unsigned)IV_G_BATCH_REPETITIONS,
        (unsigned)IV_G_BATCH_EXECUTIONS,
        (unsigned)sizeof(batch.output)
    );

    for (uint32_t batch_index = 0U;
         batch_index < IV_G_BATCH_REPETITIONS;
         ++batch_index) {

        /*
         * Reset measurement counters only once
         * before each active-baseline pair.
         */
        batch.completed_executions = 0U;
        batch.total_drbg_cycles = 0ULL;

        const uint64_t batch_attempt_id =
            (uint64_t)batch_index + 1ULL;

        const iv_g_batch_parameters_t parameters = {
            .operation = IV_G_BATCH_DRBG_GENERATION,
            .batch_index = batch_index,
            .requested_executions = IV_G_BATCH_EXECUTIONS,
            .payload_bytes = 0U,
            .whitening_probability = 0.0f,
            .recovery_depth = 0U,
            .nominal_window_us =
                IV_G_BATCH_NOMINAL_WINDOW_US
        };

        iv_g_batch_result_t result = {0};

        const int measurement_status =
            iv_g_batch_execute_pair(
                &parameters,
                &callbacks,
                iv_g_batch_read_energy_snapshot,
                &result
            );

        const int telemetry_status =
            iv_g_batch_emit_result(
                CONFIG_DEVICE_ID,
                energy_run_id,
                batch_attempt_id,
                IV_G_BATCH_CPU_FREQUENCY_MHZ,
                IV_G_BATCH_NOMINAL_SAMPLE_MS,
                &result
            );

        const bool association_valid =
            measurement_status == 0 &&
            telemetry_status == 0 &&
            result.valid &&
            result.normalization_valid &&
            result.baseline_comparable &&
            result.active.before.energy_run_id ==
                energy_run_id &&
            result.active.after.energy_run_id ==
                energy_run_id &&
            result.baseline.before.energy_run_id ==
                energy_run_id &&
            result.baseline.after.energy_run_id ==
                energy_run_id &&
            result.active.completed_executions ==
                IV_G_BATCH_EXECUTIONS &&
            batch.completed_executions ==
                IV_G_BATCH_EXECUTIONS &&
            batch.total_drbg_cycles > 0ULL;

        /*
         * Preserve raw cycle observations and their
         * association with the physical batch.
         *
         * Final coefficient estimation is performed
         * offline using independently verified energy.
         */
        ESP_LOGI(
            TAG,
            "IV_G_DRBG_BATCH_CYCLES: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "batch_attempt_id=%" PRIu64 ", "
            "batch_index=%" PRIu32 ", "
            "completed_executions=%" PRIu32 ", "
            "total_drbg_cycles=%" PRIu64 ", "
            "output_bytes=%u, "
            "configured_cpu_frequency_mhz=%u, "
            "association_valid=%u, "
            "nominal_protocol_compliant=%u, "
            "negative_net_energy=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            batch_attempt_id,
            batch_index,
            batch.completed_executions,
            batch.total_drbg_cycles,
            (unsigned)sizeof(batch.output),
            (unsigned)IV_G_BATCH_CPU_FREQUENCY_MHZ,
            (unsigned)association_valid,
            (unsigned)result.nominal_protocol_compliant,
            (unsigned)result.negative_net_energy
        );

        if (!association_valid) {

            iv_g_drbg_batch_cleanup(&batch);

            ESP_LOGE(
                TAG,
                "IV-B DRBG batch rejected: "
                "batch_index=%" PRIu32,
                batch_index
            );

            return -1;
        }
    }

    iv_g_drbg_batch_cleanup(&batch);

    ESP_LOGI(
        TAG,
        "IV_G_DRBG_CAMPAIGN_COMPLETE: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "completed_batches=%u, "
        "executions_per_batch=%u",
        CONFIG_DEVICE_ID,
        energy_run_id,
        (unsigned)IV_G_BATCH_REPETITIONS,
        (unsigned)IV_G_BATCH_EXECUTIONS
    );

    return 0;
}


#endif



#if defined(CONFIG_IV_G_MODE_IV_C_BATCH)

/*
 * IV-C: Auxiliary deterministic state diversification
 * energy calibration.
 *
 * Only non-operational experimental state is used.
 */
typedef struct {
    iv_a_auxiliary_t auxiliary;
    uint8_t output[32];

    uint32_t completed_executions;
    uint64_t total_auxiliary_cycles;

} iv_g_aux_batch_context_t;


/*
 * Prepare session-bound auxiliary state outside
 * the physical measurement window.
 */
static int iv_g_aux_batch_prepare(void *context)
{
    iv_g_aux_batch_context_t *batch =
        (iv_g_aux_batch_context_t *)context;

    if (batch == NULL) {
        return -1;
    }

    uint8_t seed[32] = {0};
    uint8_t session_token[32] = {0};

    iv_a_operational_secrets_t secrets = {0};

    int result = -1;

    iv_a_auxiliary_clear(&batch->auxiliary);

    mbedtls_platform_zeroize(
        batch->output,
        sizeof(batch->output)
    );

    /*
     * Use the same deterministic calibration inputs
     * as the IV-B experiment.
     */
    for (size_t i = 0; i < sizeof(seed); ++i) {
        seed[i] = (uint8_t)(i + 1U);
        session_token[i] = (uint8_t)(0xA0U + i);
    }

    if (iv_a_derive_operational_secrets(
            seed,
            session_token,
            CONFIG_DEVICE_ID,
            &secrets) != 0) {
        goto cleanup;
    }

    if (iv_a_auxiliary_init(
            &batch->auxiliary,
            secrets.s_aux) != 0) {
        goto cleanup;
    }

    result = 0;

cleanup:

    iv_a_operational_secrets_clear(&secrets);

    mbedtls_platform_zeroize(
        seed,
        sizeof(seed)
    );

    mbedtls_platform_zeroize(
        session_token,
        sizeof(session_token)
    );

    if (result != 0) {
        iv_a_auxiliary_clear(&batch->auxiliary);
    }

    return result;
}


/*
 * Execute one operationally equivalent auxiliary
 * generation and accumulate its processor cycles.
 */
static int iv_g_aux_batch_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_aux_batch_context_t *batch =
        (iv_g_aux_batch_context_t *)context;

    if (batch == NULL ||
        !batch->auxiliary.initialized ||
        execution_index != batch->completed_executions ||
        execution_index >= IV_G_BATCH_EXECUTIONS ||
        batch->auxiliary.epoch !=
            (uint64_t)execution_index) {
        return -1;
    }

    iv_g_cycle_stamp_t stamp;

    iv_g_cycle_begin(&stamp);

    const int result = iv_a_auxiliary_generate(
        &batch->auxiliary,
        batch->output,
        sizeof(batch->output)
    );

    const iv_g_cycle_result_t cycles =
        iv_g_cycle_end(&stamp);

    if (result != 0 ||
        !iv_g_cycle_result_valid(&cycles) ||
        cycles.cycles <= 0 ||
        batch->auxiliary.epoch !=
            (uint64_t)execution_index + 1ULL) {
        return -1;
    }

    const uint64_t observed_cycles =
        (uint64_t)cycles.cycles;

    if (UINT64_MAX - batch->total_auxiliary_cycles <
            observed_cycles) {
        return -1;
    }

    batch->total_auxiliary_cycles += observed_cycles;

    batch->completed_executions++;

    return 0;
}


/*
 * Duration-matched idle baseline.
 *
 * No auxiliary generation is performed.
 */
static int iv_g_aux_batch_baseline(
    void *context,
    uint32_t execution_index)
{
    const iv_g_aux_batch_context_t *batch =
        (const iv_g_aux_batch_context_t *)context;

    if (batch == NULL ||
        !batch->auxiliary.initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {
        return -1;
    }

    return 0;
}


/*
 * Clear experimental cryptographic state while
 * preserving accumulated measurement counters.
 */
static void iv_g_aux_batch_cleanup(void *context)
{
    iv_g_aux_batch_context_t *batch =
        (iv_g_aux_batch_context_t *)context;

    if (batch == NULL) {
        return;
    }

    iv_a_auxiliary_clear(&batch->auxiliary);

    mbedtls_platform_zeroize(
        batch->output,
        sizeof(batch->output)
    );
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_C_BATCH)

/*
 * IV-C AES calibration.
 *
 * Match the runtime AES accounting boundary:
 * AES-256 key setup plus 32-byte CTR processing.
 *
 * Whitening decisions, conditioning and final XOR
 * are not part of the AES cycle denominator.
 */
typedef struct {
    uint8_t key[32];

    bool initialized;

    uint32_t completed_executions;

    uint64_t total_aes_cycles;
    uint64_t total_key_setup_cycles;
    uint64_t total_ctr_cycles;

} iv_g_aes_batch_context_t;


/*
 * Derive the experimental whitening key outside
 * the physical measurement window.
 */
static int iv_g_aes_batch_prepare(void *context)
{
    iv_g_aes_batch_context_t *batch =
        (iv_g_aes_batch_context_t *)context;

    if (batch == NULL) {
        return -1;
    }

    uint8_t seed[32] = {0};
    uint8_t session_token[32] = {0};

    iv_a_operational_secrets_t secrets = {0};

    int result = -1;

    batch->initialized = false;

    mbedtls_platform_zeroize(
        batch->key,
        sizeof(batch->key)
    );

    for (size_t i = 0; i < sizeof(seed); ++i) {
        seed[i] = (uint8_t)(i + 1U);
        session_token[i] = (uint8_t)(0xA0U + i);
    }

    if (iv_a_derive_operational_secrets(
            seed,
            session_token,
            CONFIG_DEVICE_ID,
            &secrets) != 0) {
        goto cleanup;
    }

    memcpy(
        batch->key,
        secrets.k_white,
        sizeof(batch->key)
    );

    batch->initialized = true;

    result = 0;

cleanup:

    iv_a_operational_secrets_clear(&secrets);

    mbedtls_platform_zeroize(
        seed,
        sizeof(seed)
    );

    mbedtls_platform_zeroize(
        session_token,
        sizeof(session_token)
    );

    return result;
}


/*
 * Execute the AES operations included in
 * runtime C_AES accounting.
 */
static int iv_g_aes_batch_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_aes_batch_context_t *batch =
        (iv_g_aes_batch_context_t *)context;

    if (batch == NULL ||
        !batch->initialized ||
        execution_index != batch->completed_executions ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {
        return -1;
    }

    uint8_t counter[16] = {0};
    uint8_t stream[32] = {0};
    uint8_t stream_block[16] = {0};

    size_t nc_off = 0U;

    /*
     * Non-operational experimental counter.
     * Each execution receives a distinct counter
     * range within the current batch.
     */
    uint64_t counter_value =
        ((uint64_t)execution_index + 1ULL) << 32;

    for (int i = 15; i >= 8; --i) {
        counter[i] =
            (uint8_t)(counter_value & 0xffU);

        counter_value >>= 8;
    }

    mbedtls_aes_context aes;

    mbedtls_aes_init(&aes);

    iv_g_cycle_stamp_t stamp = {0};

    int result = -1;

    /*
     * Component 1: AES-256 key setup.
     */
    iv_g_cycle_begin(&stamp);

    const int key_result =
        mbedtls_aes_setkey_enc(
            &aes,
            batch->key,
            256
        );

    const iv_g_cycle_result_t key_cycles =
        iv_g_cycle_end(&stamp);

    if (key_result != 0 ||
        !iv_g_cycle_result_valid(&key_cycles) ||
        key_cycles.cycles <= 0) {
        goto cleanup;
    }

    /*
     * Component 2: AES-CTR processing.
     *
     * Match the production 32-byte in-place
     * keystream generation workload.
     */
    iv_g_cycle_begin(&stamp);

    const int ctr_result =
        mbedtls_aes_crypt_ctr(
            &aes,
            sizeof(stream),
            &nc_off,
            counter,
            stream_block,
            stream,
            stream
        );

    const iv_g_cycle_result_t ctr_cycles =
        iv_g_cycle_end(&stamp);

    if (ctr_result != 0 ||
        !iv_g_cycle_result_valid(&ctr_cycles) ||
        ctr_cycles.cycles <= 0) {
        goto cleanup;
    }

    const uint64_t key_count =
        (uint64_t)key_cycles.cycles;

    const uint64_t ctr_count =
        (uint64_t)ctr_cycles.cycles;

    if (UINT64_MAX - key_count < ctr_count) {
        goto cleanup;
    }

    const uint64_t total_count =
        key_count + ctr_count;

    if (UINT64_MAX - batch->total_aes_cycles <
            total_count ||
        UINT64_MAX - batch->total_key_setup_cycles <
            key_count ||
        UINT64_MAX - batch->total_ctr_cycles <
            ctr_count) {
        goto cleanup;
    }

    batch->total_key_setup_cycles += key_count;

    batch->total_ctr_cycles += ctr_count;

    batch->total_aes_cycles += total_count;

    batch->completed_executions++;

    result = 0;

cleanup:

    mbedtls_aes_free(&aes);

    mbedtls_platform_zeroize(
        counter,
        sizeof(counter)
    );

    mbedtls_platform_zeroize(
        stream,
        sizeof(stream)
    );

    mbedtls_platform_zeroize(
        stream_block,
        sizeof(stream_block)
    );

    return result;
}


/*
 * Matched baseline retaining non-AES preparation
 * and cleanup without AES key setup or CTR processing.
 */
static int iv_g_aes_batch_baseline(
    void *context,
    uint32_t execution_index)
{
    const iv_g_aes_batch_context_t *batch =
        (const iv_g_aes_batch_context_t *)context;

    if (batch == NULL ||
        !batch->initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {
        return -1;
    }

    uint8_t counter[16] = {0};
    uint8_t stream[32] = {0};
    uint8_t stream_block[16] = {0};

    uint64_t counter_value =
        ((uint64_t)execution_index + 1ULL) << 32;

    for (int i = 15; i >= 8; --i) {
        counter[i] =
            (uint8_t)(counter_value & 0xffU);

        counter_value >>= 8;
    }

    mbedtls_aes_context aes;

    mbedtls_aes_init(&aes);
    mbedtls_aes_free(&aes);

    mbedtls_platform_zeroize(
        counter,
        sizeof(counter)
    );

    mbedtls_platform_zeroize(
        stream,
        sizeof(stream)
    );

    mbedtls_platform_zeroize(
        stream_block,
        sizeof(stream_block)
    );

    return 0;
}


/*
 * Clear experimental key material without
 * removing accumulated cycle observations.
 */
static void iv_g_aes_batch_cleanup(void *context)
{
    iv_g_aes_batch_context_t *batch =
        (iv_g_aes_batch_context_t *)context;

    if (batch == NULL) {
        return;
    }

    mbedtls_platform_zeroize(
        batch->key,
        sizeof(batch->key)
    );

    batch->initialized = false;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_C_BATCH)

/*
 * Execute the two required IV-C calibration campaigns
 * using the existing physical energy batch engine.
 */
static int iv_g_run_iv_c_batches(void)
{
    iv_g_aux_batch_context_t auxiliary = {0};

    iv_g_aes_batch_context_t aes = {0};

    const iv_g_batch_callbacks_t auxiliary_callbacks = {
        .context = &auxiliary,
        .prepare = iv_g_aux_batch_prepare,
        .execute = iv_g_aux_batch_execute,
        .baseline = iv_g_aux_batch_baseline,
        .cleanup = iv_g_aux_batch_cleanup
    };

    const iv_g_batch_callbacks_t aes_callbacks = {
        .context = &aes,
        .prepare = iv_g_aes_batch_prepare,
        .execute = iv_g_aes_batch_execute,
        .baseline = iv_g_aes_batch_baseline,
        .cleanup = iv_g_aes_batch_cleanup
    };

    iv_g_batch_snapshot_t initial_snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(
            &initial_snapshot) != 0 ||
        !initial_snapshot.valid ||
        initial_snapshot.energy_run_id != energy_run_id ||
        energy_run_id == 0ULL) {

        ESP_LOGE(
            TAG,
            "IV-C calibration requires valid energy monitoring"
        );

        return -1;
    }

    /*
     * Campaign 0: auxiliary generation.
     * Campaign 1: AES key setup and CTR processing.
     *
     * Attempt identifiers remain unique across
     * both campaigns within the same energy run.
     */
    for (uint32_t campaign = 0U;
         campaign < 2U;
         ++campaign) {

        const bool aes_campaign = campaign == 1U;

        const char *component =
            aes_campaign ? "AES" : "AUXILIARY";

        const iv_g_batch_callbacks_t *callbacks =
            aes_campaign
                ? &aes_callbacks
                : &auxiliary_callbacks;

        ESP_LOGI(
            TAG,
            "IV_G_IV_C_CAMPAIGN_START: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "batches=%u, "
            "executions_per_batch=%u, "
            "output_bytes=32",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );

        for (uint32_t batch_index = 0U;
             batch_index < IV_G_BATCH_REPETITIONS;
             ++batch_index) {

            auxiliary.completed_executions = 0U;
            auxiliary.total_auxiliary_cycles = 0ULL;

            aes.completed_executions = 0U;
            aes.total_aes_cycles = 0ULL;
            aes.total_key_setup_cycles = 0ULL;
            aes.total_ctr_cycles = 0ULL;

            const uint64_t batch_attempt_id =
                (uint64_t)campaign *
                    IV_G_BATCH_REPETITIONS +
                (uint64_t)batch_index + 1ULL;

            const iv_g_batch_parameters_t parameters = {
                .operation =
                    aes_campaign
                        ? IV_G_BATCH_WHITENING
                        : IV_G_BATCH_AUXILIARY_GENERATION,

                .batch_index = batch_index,

                .requested_executions =
                    IV_G_BATCH_EXECUTIONS,

                .payload_bytes = 0U,

                .whitening_probability =
                    aes_campaign
                        ? IV_G_BATCH_WHITENING_HIGH
                        : IV_G_BATCH_WHITENING_LOW,

                .recovery_depth = 0U,

                .nominal_window_us =
                    IV_G_BATCH_NOMINAL_WINDOW_US
            };

            iv_g_batch_result_t result = {0};

            const int batch_status =
                iv_g_batch_execute_pair(
                    &parameters,
                    callbacks,
                    iv_g_batch_read_energy_snapshot,
                    &result
                );

            const int telemetry_status =
                iv_g_batch_emit_result(
                    CONFIG_DEVICE_ID,
                    energy_run_id,
                    batch_attempt_id,
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                    IV_G_BATCH_NOMINAL_SAMPLE_MS,
                    &result
                );

            const uint32_t completed_executions =
                aes_campaign
                    ? aes.completed_executions
                    : auxiliary.completed_executions;

            const uint64_t total_cycles =
                aes_campaign
                    ? aes.total_aes_cycles
                    : auxiliary.total_auxiliary_cycles;

            const bool component_cycles_valid =
                aes_campaign
                    ? (
                        aes.total_key_setup_cycles > 0ULL &&
                        aes.total_ctr_cycles > 0ULL &&
                        UINT64_MAX -
                            aes.total_key_setup_cycles >=
                            aes.total_ctr_cycles &&
                        aes.total_aes_cycles ==
                            aes.total_key_setup_cycles +
                            aes.total_ctr_cycles
                    )
                    : auxiliary.total_auxiliary_cycles > 0ULL;

            const bool association_valid =
                batch_status == 0 &&
                telemetry_status == 0 &&
                result.valid &&
                result.normalization_valid &&
                result.baseline_comparable &&
                result.active.before.energy_run_id == energy_run_id &&
                result.active.after.energy_run_id == energy_run_id &&
                result.baseline.before.energy_run_id == energy_run_id &&
                result.baseline.after.energy_run_id == energy_run_id &&
                result.active.completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&
                completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&
                total_cycles > 0ULL &&
                component_cycles_valid;

            ESP_LOGI(
                TAG,
                "IV_G_IV_C_BATCH_CYCLES: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "batch_attempt_id=%" PRIu64 ", "
                "batch_index=%u, "
                "component=%s, "
                "completed_executions=%u, "
                "total_cycles=%" PRIu64 ", "
                "auxiliary_cycles=%" PRIu64 ", "
                "aes_key_setup_cycles=%" PRIu64 ", "
                "aes_ctr_cycles=%" PRIu64 ", "
                "output_bytes=32, "
                "configured_cpu_frequency_mhz=%u, "
                "association_valid=%u, "
                "nominal_protocol_compliant=%u, "
                "negative_net_energy=%u",
                CONFIG_DEVICE_ID,
                energy_run_id,
                batch_attempt_id,
                (unsigned int)batch_index,
                component,
                (unsigned int)completed_executions,
                total_cycles,
                auxiliary.total_auxiliary_cycles,
                aes.total_key_setup_cycles,
                aes.total_ctr_cycles,
                (unsigned int)
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                (unsigned int)association_valid,
                (unsigned int)
                    result.nominal_protocol_compliant,
                (unsigned int)
                    result.negative_net_energy
            );

            if (!association_valid) {

                ESP_LOGE(
                    TAG,
                    "IV-C calibration failed: "
                    "component=%s, batch_index=%u",
                    component,
                    (unsigned int)batch_index
                );

                iv_g_aux_batch_cleanup(&auxiliary);
                iv_g_aes_batch_cleanup(&aes);

                return -1;
            }
        }

        ESP_LOGI(
            TAG,
            "IV_G_IV_C_CAMPAIGN_COMPLETE: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "completed_batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );
    }

    iv_g_aux_batch_cleanup(&auxiliary);
    iv_g_aes_batch_cleanup(&aes);

    return 0;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_D_BATCH)

/*
 * IV-D / IV-G(c):
 *
 * Calibrate the same combined KDF boundary used by
 * production runtime cycle accounting:
 *
 *   temporary KDF
 *   forward session-key KDF
 *   operational epoch-key KDF
 *
 * Experimental state is isolated from live sessions.
 */
typedef struct {

    iv_a_key_manager_t manager;

    iv_a_epoch_keys_t epoch_keys;

    uint8_t t_sess[32];

    uint8_t w_t[32];

    uint8_t k_temp[32];

    bool initialized;

    uint32_t completed_executions;

    uint64_t total_temporary_kdf_cycles;

    uint64_t total_session_kdf_cycles;

    uint64_t total_operational_kdf_cycles;

    uint64_t total_kdf_cycles;

} iv_g_kdf_batch_context_t;


static int iv_g_kdf_batch_prepare(void *opaque)
{
    iv_g_kdf_batch_context_t *context = opaque;

    if (context == NULL) {
        return -1;
    }

    uint8_t shared_secret[32] = {0};

    iv_a_key_manager_clear(&context->manager);

    iv_a_epoch_keys_clear(&context->epoch_keys);

    context->initialized = false;

    /*
     * Synthetic experimental inputs only.
     * Never use live operational key material.
     */
    for (size_t i = 0; i < 32U; ++i) {

        shared_secret[i] = (uint8_t)(i + 1U);

        context->t_sess[i] =
            (uint8_t)(0xA0U + i);

        context->w_t[i] =
            (uint8_t)(0x40U + i);
    }

    int rc = iv_a_derive_temporary_key(
        context->w_t,
        context->t_sess,
        CONFIG_DEVICE_ID,
        0U,
        context->k_temp
    );

    if (rc == 0) {

        rc = iv_a_key_manager_initialize(
            &context->manager,
            shared_secret,
            context->k_temp,
            context->t_sess,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0U
        );
    }

    if (rc == 0) {

        rc = iv_a_key_manager_get_epoch_keys(
            &context->manager,
            context->t_sess,
            CONFIG_DEVICE_ID,
            &context->epoch_keys
        );
    }

    mbedtls_platform_zeroize(
        shared_secret,
        sizeof(shared_secret)
    );

    mbedtls_platform_zeroize(
        context->k_temp,
        sizeof(context->k_temp)
    );

    if (rc != 0) {

        iv_a_key_manager_clear(&context->manager);

        iv_a_epoch_keys_clear(&context->epoch_keys);

        return -1;
    }

    context->initialized = true;

    return 0;
}


static int iv_g_kdf_batch_execute(
    void *opaque,
    uint32_t execution_index
)
{
    iv_g_kdf_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        !context->manager.initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS ||
        execution_index != context->completed_executions ||
        context->manager.epoch != execution_index) {

        return -1;
    }

    const uint64_t next_epoch =
        (uint64_t)execution_index + 1U;

    iv_g_cycle_stamp_t stamp = {0};

    iv_g_cycle_result_t temporary_cycles;

    iv_g_cycle_result_t session_cycles;

    iv_g_cycle_result_t operational_cycles;

    int rc;

    /*
     * 1. Temporary key derivation.
     */
    iv_g_cycle_begin(&stamp);

    rc = iv_a_derive_temporary_key(
        context->w_t,
        context->t_sess,
        CONFIG_DEVICE_ID,
        next_epoch,
        context->k_temp
    );

    temporary_cycles = iv_g_cycle_end(&stamp);

    if (rc != 0 ||
        !iv_g_cycle_result_valid(&temporary_cycles) ||
        temporary_cycles.cycles <= 0) {

        goto failure;
    }

    /*
     * 2. Forward-only session-key evolution.
     */
    iv_g_cycle_begin(&stamp);

    rc = iv_a_key_manager_advance(
        &context->manager,
        context->k_temp,
        context->t_sess,
        next_epoch
    );

    session_cycles = iv_g_cycle_end(&stamp);

    if (rc != 0 ||
        !iv_g_cycle_result_valid(&session_cycles) ||
        session_cycles.cycles <= 0 ||
        context->manager.epoch != next_epoch) {

        goto failure;
    }

    /*
     * Match the production operational-key boundary.
     */
    iv_a_epoch_keys_clear(&context->epoch_keys);

    /*
     * 3. Derive AEAD and both nonce keys.
     */
    iv_g_cycle_begin(&stamp);

    rc = iv_a_key_manager_get_epoch_keys(
        &context->manager,
        context->t_sess,
        CONFIG_DEVICE_ID,
        &context->epoch_keys
    );

    operational_cycles = iv_g_cycle_end(&stamp);

    if (rc != 0 ||
        !iv_g_cycle_result_valid(&operational_cycles) ||
        operational_cycles.cycles <= 0) {

        goto failure;
    }

    const uint64_t temporary =
        (uint64_t)temporary_cycles.cycles;

    const uint64_t session =
        (uint64_t)session_cycles.cycles;

    const uint64_t operational =
        (uint64_t)operational_cycles.cycles;

    if (temporary > UINT64_MAX - session ||
        temporary + session > UINT64_MAX - operational) {

        goto failure;
    }

    const uint64_t total =
        temporary + session + operational;

    if (context->total_temporary_kdf_cycles >
            UINT64_MAX - temporary ||

        context->total_session_kdf_cycles >
            UINT64_MAX - session ||

        context->total_operational_kdf_cycles >
            UINT64_MAX - operational ||

        context->total_kdf_cycles >
            UINT64_MAX - total) {

        goto failure;
    }

    context->total_temporary_kdf_cycles += temporary;

    context->total_session_kdf_cycles += session;

    context->total_operational_kdf_cycles += operational;

    context->total_kdf_cycles += total;

    ++context->completed_executions;

    mbedtls_platform_zeroize(
        context->k_temp,
        sizeof(context->k_temp)
    );

    return 0;

failure:

    mbedtls_platform_zeroize(
        context->k_temp,
        sizeof(context->k_temp)
    );

    context->initialized = false;

    return -1;
}


static int iv_g_kdf_batch_baseline(
    void *opaque,
    uint32_t execution_index
)
{
    iv_g_kdf_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {

        return -1;
    }

    /*
     * Retain common explicit cleanup operations.
     * Do not execute HKDF or advance the session key.
     */
    iv_a_epoch_keys_clear(&context->epoch_keys);

    mbedtls_platform_zeroize(
        context->k_temp,
        sizeof(context->k_temp)
    );

    return 0;
}


static void iv_g_kdf_batch_cleanup(void *opaque)
{
    iv_g_kdf_batch_context_t *context = opaque;

    if (context == NULL) {
        return;
    }

    iv_a_key_manager_clear(&context->manager);

    iv_a_epoch_keys_clear(&context->epoch_keys);

    mbedtls_platform_zeroize(
        context->t_sess,
        sizeof(context->t_sess)
    );

    mbedtls_platform_zeroize(
        context->w_t,
        sizeof(context->w_t)
    );

    mbedtls_platform_zeroize(
        context->k_temp,
        sizeof(context->k_temp)
    );

    context->initialized = false;

    /*
     * Preserve non-secret completed-operation and
     * cycle counters for subsequent batch telemetry.
     */
}

#endif




#if defined(CONFIG_IV_G_MODE_IV_F_BATCH)

#define IV_G_RECOVERY_EXPERIMENT_DEPTH 3U

typedef struct {

    iv_a_operational_state_t initial_state;

    iv_a_recovery_candidate_context_t candidate;

    iv_a_sync_response_t response;

    uint8_t t_sess[32];

    float whitening_probability;

    bool initialized;

    uint32_t completed_executions;

    uint64_t reconstructed_epochs;

    uint64_t total_replay_cycles;

} iv_g_recovery_batch_context_t;


static int iv_g_recovery_batch_prepare(void *opaque)
{
    iv_g_recovery_batch_context_t *context = opaque;

    if (context == NULL ||
        (context->whitening_probability != 0.0f &&
         context->whitening_probability != 0.5f &&
         context->whitening_probability != 1.0f)) {

        return -1;
    }

    uint8_t seed[32] = {0};

    uint8_t shared_secret[32] = {0};

    /*
     * Batch counters are initialized by the runner.
     * Preserve active results during baseline preparation.
     */
    context->initialized = false;

    iv_a_operational_state_clear(
        &context->initial_state
    );

    memset(
        &context->candidate,
        0,
        sizeof(context->candidate)
    );

    memset(
        &context->response,
        0,
        sizeof(context->response)
    );

    /*
     * Synthetic experimental state only.
     * Never installed into a live session.
     */
    for (size_t i = 0; i < 32U; ++i) {

        seed[i] = (uint8_t)(i + 1U);

        shared_secret[i] =
            (uint8_t)(0x40U + i);

        context->t_sess[i] =
            (uint8_t)(0xA0U + i);
    }

    const int rc =
        iv_a_operational_state_initialize_initial(
            &context->initial_state,
            seed,
            shared_secret,
            context->t_sess,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f
        );

    mbedtls_platform_zeroize(
        seed,
        sizeof(seed)
    );

    mbedtls_platform_zeroize(
        shared_secret,
        sizeof(shared_secret)
    );

    if (rc != 0 ||
        !context->initial_state.initialized ||
        context->initial_state.epoch != 0U) {

        iv_a_operational_state_clear(
            &context->initial_state
        );

        return -1;
    }

    /*
     * Synthetic replay-history fixture.
     * This is not an authenticated network response.
     */
    context->response.decision =
        IV_A_SYNC_REPLAY_REQUIRED;

    context->response.target_epoch =
        IV_G_RECOVERY_EXPERIMENT_DEPTH;

    context->response.probability_count =
        IV_G_RECOVERY_EXPERIMENT_DEPTH;

    for (uint32_t i = 0;
         i < IV_G_RECOVERY_EXPERIMENT_DEPTH;
         ++i) {

        context->response.whitening_probability[i] =
            context->whitening_probability;
    }

    context->initialized = true;

    return 0;
}


static int iv_g_recovery_batch_execute(
    void *opaque,
    uint32_t execution_index)
{
    iv_g_recovery_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        execution_index != context->completed_executions ||
        context->initial_state.epoch != 0U) {

        return -1;
    }

    int result = -1;

    uint64_t replay_cycles = 0ULL;

    if (iv_a_recovery_candidate_begin(
            &context->candidate,
            &context->initial_state,
            context->t_sess,
            CONFIG_DEVICE_ID,
            &context->response
        ) != 0) {

        goto cleanup;
    }

    for (uint64_t epoch = 1ULL;
         epoch <= IV_G_RECOVERY_EXPERIMENT_DEPTH;
         ++epoch) {

        iv_g_recovery_epoch_measurement_t measurement = {0};

        if (iv_a_recovery_candidate_replay_epoch_measured(
                &context->candidate,
                epoch,
                &measurement
            ) != 0 ||
            !measurement.reconstruction_succeeded ||
            measurement.candidate_epoch_after != epoch ||
            !iv_g_cycle_result_valid(
                &measurement.replay_cycles
            )) {

            goto cleanup;
        }

        const uint64_t cycles =
            (uint64_t)measurement.replay_cycles.cycles;

        if (replay_cycles > UINT64_MAX - cycles) {

            goto cleanup;
        }

        replay_cycles += cycles;
    }

    if (context->candidate.candidate.epoch !=
            IV_G_RECOVERY_EXPERIMENT_DEPTH ||
        context->candidate.next_probability_index !=
            IV_G_RECOVERY_EXPERIMENT_DEPTH ||
        context->initial_state.epoch != 0U ||
        context->total_replay_cycles >
            UINT64_MAX - replay_cycles ||
        context->reconstructed_epochs >
            UINT64_MAX - IV_G_RECOVERY_EXPERIMENT_DEPTH ||
        context->completed_executions == UINT32_MAX) {

        goto cleanup;
    }

    context->total_replay_cycles += replay_cycles;

    context->reconstructed_epochs +=
        IV_G_RECOVERY_EXPERIMENT_DEPTH;

    context->completed_executions++;

    result = 0;

cleanup:

    /*
     * Discard the synthetic candidate.
     * No authenticated commitment is attempted.
     */
    iv_a_recovery_candidate_rollback(
        &context->candidate
    );

    return result;
}


static int iv_g_recovery_batch_baseline(
    void *opaque,
    uint32_t execution_index)
{
    (void)opaque;
    (void)execution_index;

    return 0;
}


static void iv_g_recovery_batch_cleanup(void *opaque)
{
    iv_g_recovery_batch_context_t *context = opaque;

    if (context == NULL) {

        return;
    }

    iv_a_recovery_candidate_rollback(
        &context->candidate
    );

    iv_a_operational_state_clear(
        &context->initial_state
    );

    mbedtls_platform_zeroize(
        context->t_sess,
        sizeof(context->t_sess)
    );

    memset(
        &context->response,
        0,
        sizeof(context->response)
    );

    context->initialized = false;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_F_BATCH)

#include "rekey_batch_fixtures.h"

typedef struct {

    iv_a_operational_state_t initial_state;

    iv_a_rekey_state_adapter_t adapter;

    iv_a_rekey_transaction_callbacks_t callbacks;

    bool initialized;

    uint32_t completed_executions;

    uint64_t total_rekey_cycles;

} iv_g_partial_rekey_batch_context_t;


static int iv_g_partial_rekey_batch_prepare(void *opaque)
{
    iv_g_partial_rekey_batch_context_t *context = opaque;

    if (context == NULL ||
        strcmp(CONFIG_DEVICE_ID,
               iv_g_rekey_fixture_device_id) != 0 ||
        IV_G_REKEY_FIXTURE_COUNT != IV_G_BATCH_EXECUTIONS) {

        return -1;
    }

    /*
     * Batch counters are initialized by the runner.
     * Preserve active results during baseline preparation.
     */
    context->initialized = false;

    iv_a_operational_state_clear(
        &context->initial_state
    );

    memset(
        &context->adapter,
        0,
        sizeof(context->adapter)
    );

    memset(
        &context->callbacks,
        0,
        sizeof(context->callbacks)
    );

    uint8_t seed[32] = {0};

    for (size_t i = 0; i < sizeof(seed); ++i) {

        seed[i] = (uint8_t)(i + 1U);
    }

    const int rc =
        iv_a_operational_state_initialize(
            &context->initial_state,
            seed,
            iv_g_rekey_fixture_session,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f
        );

    mbedtls_platform_zeroize(
        seed,
        sizeof(seed)
    );

    if (rc != 0 ||
        !context->initial_state.initialized ||
        context->initial_state.epoch != 0U) {

        goto failure;
    }

    if (iv_a_rekey_state_adapter_init(
            &context->adapter,
            &context->initial_state,
            iv_g_rekey_fixture_session,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f
        ) != 0) {

        goto failure;
    }

    iv_a_rekey_state_adapter_get_callbacks(
        &context->adapter,
        &context->callbacks
    );

    if (context->callbacks.prepare_candidate == NULL ||
        context->callbacks.rollback_candidate == NULL) {

        goto failure;
    }

    context->initialized = true;

    return 0;

failure:

    iv_a_rekey_state_adapter_clear(
        &context->adapter
    );

    iv_a_operational_state_clear(
        &context->initial_state
    );

    return -1;
}


static int iv_g_partial_rekey_batch_execute(
    void *opaque,
    uint32_t execution_index)
{
    iv_g_partial_rekey_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        execution_index >= IV_G_REKEY_FIXTURE_COUNT ||
        execution_index != context->completed_executions ||
        context->adapter.candidate_prepared) {

        return -1;
    }

    const iv_g_rekey_fixture_t *fixture =
        &iv_g_rekey_fixtures[execution_index];

    iv_a_rekey_keys_t keys = {0};

    uint8_t nonce_device[IV_A_REKEY_NONCE_SIZE] = {0};

    uint8_t nonce_coordinator[IV_A_REKEY_NONCE_SIZE] = {0};

    uint8_t new_seed[32] = {0};

    uint8_t request[IV_A_REKEY_PROTOCOL_MAX_SIZE] = {0};

    size_t request_length = 0U;

    uint64_t accepted_counter = 0ULL;

    int result = -1;

    iv_g_cycle_stamp_t stamp = {0};

    iv_g_cycle_begin(&stamp);

    /*
     * Reuse the production request-side computations.
     * All counters and keys belong to the isolated fixture.
     */

    if (iv_a_rekey_derive_protocol_keys(
            iv_g_rekey_fixture_key,
            iv_g_rekey_fixture_session,
            &keys
        ) != 0) {

        goto cleanup;
    }

    if (iv_a_rekey_derive_nonce(
            keys.mac_key,
            iv_g_rekey_fixture_session,
            CONFIG_DEVICE_ID,
            fixture->device_counter,
            IV_A_REKEY_MESSAGE_REQUEST,
            nonce_device
        ) != 0) {

        goto cleanup;
    }

    if (iv_a_rekey_build_request(
            &keys,
            iv_g_rekey_fixture_session,
            CONFIG_DEVICE_ID,
            fixture->device_counter,
            nonce_device,
            request,
            sizeof(request),
            &request_length
        ) != 0 ||
        request_length == 0U) {

        goto cleanup;
    }

    /*
     * Authenticate the coordinator-generated response.
     */

    if (iv_a_rekey_accept_response(
            &keys,
            iv_g_rekey_fixture_session,
            CONFIG_DEVICE_ID,
            fixture->device_counter,
            fixture->coordinator_counter - 1ULL,
            nonce_device,
            fixture->response,
            sizeof(fixture->response),
            &accepted_counter,
            nonce_coordinator
        ) != 0 ||
        accepted_counter != fixture->coordinator_counter) {

        goto cleanup;
    }

    /*
     * Derive the replacement seed using the production KDF.
     */

    if (iv_a_rekey_derive_seed(
            iv_g_rekey_fixture_key,
            nonce_device,
            nonce_coordinator,
            fixture->device_counter,
            accepted_counter,
            iv_g_rekey_fixture_session,
            new_seed
        ) != 0) {

        goto cleanup;
    }

    /*
     * Prepare the epoch-zero replacement state.
     * No persistent checkpoint or live commitment.
     */

    if (context->callbacks.prepare_candidate(
            context->callbacks.context,
            new_seed
        ) != 0 ||
        !context->adapter.candidate_prepared ||
        !context->adapter.candidate_state.initialized ||
        context->adapter.candidate_state.epoch != 0U) {

        goto cleanup;
    }

    result = 0;

cleanup:

    /*
     * Verify agreement with the existing coordinator.
     */

    if (result == 0 &&
        memcmp(
            new_seed,
            fixture->expected_seed,
            sizeof(new_seed)
        ) != 0) {

        result = -1;
    }

    context->callbacks.rollback_candidate(
        context->callbacks.context
    );

    iv_a_rekey_clear_protocol_keys(&keys);

    mbedtls_platform_zeroize(
        nonce_device,
        sizeof(nonce_device)
    );

    mbedtls_platform_zeroize(
        nonce_coordinator,
        sizeof(nonce_coordinator)
    );

    mbedtls_platform_zeroize(
        new_seed,
        sizeof(new_seed)
    );

    mbedtls_platform_zeroize(
        request,
        sizeof(request)
    );

    const iv_g_cycle_result_t cycles =
        iv_g_cycle_end(&stamp);

    if (result != 0 ||
        !iv_g_cycle_result_valid(&cycles) ||
        context->adapter.candidate_prepared ||
        context->initial_state.epoch != 0U ||
        context->total_rekey_cycles >
            UINT64_MAX - (uint64_t)cycles.cycles ||
        context->completed_executions == UINT32_MAX) {

        return -1;
    }

    context->total_rekey_cycles +=
        (uint64_t)cycles.cycles;

    context->completed_executions++;

    return 0;
}


static int iv_g_partial_rekey_batch_baseline(
    void *opaque,
    uint32_t execution_index)
{
    (void)opaque;
    (void)execution_index;

    return 0;
}


static void iv_g_partial_rekey_batch_cleanup(void *opaque)
{
    iv_g_partial_rekey_batch_context_t *context = opaque;

    if (context == NULL) {

        return;
    }

    iv_a_rekey_state_adapter_clear(
        &context->adapter
    );

    iv_a_operational_state_clear(
        &context->initial_state
    );

    memset(
        &context->callbacks,
        0,
        sizeof(context->callbacks)
    );

    context->initialized = false;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_F_BATCH)

/*
 * IV-F computational campaigns.
 *
 * Recovery: three reconstructed epochs under each
 * configured whitening probability.
 *
 * Partial rekey: authenticated response processing
 * and replacement-state computation.
 *
 * Neither campaign modifies a live session.
 */


#if defined(CONFIG_IV_G_IV_F_COMPUTATION_ONLY)

/*
 * Isolated IV-F computational measurements.
 * No physical energy accounting or live session commitment.
 */
static int iv_g_run_iv_f_computation_only(void)
{
    static iv_g_recovery_batch_context_t recovery;
    static iv_g_partial_rekey_batch_context_t rekey;

    const char *const campaign_names[] = {
        "RECOVERY_HIGH",
        "RECOVERY_MEDIUM",
        "RECOVERY_LOW",
        "PARTIAL_REKEY_COMPUTATION"
    };

    const float probabilities[] = {
        IV_G_BATCH_WHITENING_HIGH,
        IV_G_BATCH_WHITENING_MEDIUM,
        IV_G_BATCH_WHITENING_LOW,
        IV_G_BATCH_WHITENING_LOW
    };

    for (uint32_t campaign = 0U;
         campaign < 4U;
         ++campaign) {

        const bool is_recovery = campaign < 3U;
        const char *component = campaign_names[campaign];
        const float probability = probabilities[campaign];

        ESP_LOGI(
            TAG,
            "IV_F_COMPUTATION_CAMPAIGN_START: "
            "device_id=%s, component=%s, "
            "whitening_probability=%.9g, "
            "batches=%u, executions_per_batch=%u, "
            "physical_energy_measurement_valid=0",
            CONFIG_DEVICE_ID,
            component,
            (double)probability,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );

        for (uint32_t batch = 0U;
             batch < IV_G_BATCH_REPETITIONS;
             ++batch) {

            recovery.completed_executions = 0U;
            recovery.reconstructed_epochs = 0ULL;
            recovery.total_replay_cycles = 0ULL;
            recovery.whitening_probability = probability;

            rekey.completed_executions = 0U;
            rekey.total_rekey_cycles = 0ULL;

            const int prepare_result = is_recovery
                ? iv_g_recovery_batch_prepare(&recovery)
                : iv_g_partial_rekey_batch_prepare(&rekey);

            if (prepare_result != 0) {
                iv_g_recovery_batch_cleanup(&recovery);
                iv_g_partial_rekey_batch_cleanup(&rekey);

                ESP_LOGE(
                    TAG,
                    "IV_F_COMPUTATION_PREPARE_FAILED: "
                    "component=%s, batch_index=%u",
                    component,
                    (unsigned int)batch
                );

                return -1;
            }

            uint32_t failed_executions = 0U;
            uint64_t total_operation_us = 0ULL;

            for (uint32_t execution = 0U;
                 execution < IV_G_BATCH_EXECUTIONS;
                 ++execution) {

                const int64_t start_us = esp_timer_get_time();

                const int rc = is_recovery
                    ? iv_g_recovery_batch_execute(
                        &recovery, execution)
                    : iv_g_partial_rekey_batch_execute(
                        &rekey, execution);

                const int64_t end_us = esp_timer_get_time();

                if (rc != 0 ||
                    start_us < 0 ||
                    end_us <= start_us ||
                    total_operation_us >
                        UINT64_MAX -
                        (uint64_t)(end_us - start_us)) {

                    failed_executions++;
                    break;
                }

                total_operation_us +=
                    (uint64_t)(end_us - start_us);

                /*
                 * Yield outside the measured operation.
                 */
                vTaskDelay(1);
            }

            const uint32_t completed = is_recovery
                ? recovery.completed_executions
                : rekey.completed_executions;

            const uint64_t total_cycles = is_recovery
                ? recovery.total_replay_cycles
                : rekey.total_rekey_cycles;

            const uint64_t reconstructed_epochs = is_recovery
                ? recovery.reconstructed_epochs
                : 0ULL;

            const uint32_t recovery_depth = is_recovery
                ? IV_G_RECOVERY_EXPERIMENT_DEPTH
                : 0U;

            const bool work_valid =
                reconstructed_epochs ==
                    (uint64_t)completed * recovery_depth;

            const bool computation_valid =
                failed_executions == 0U &&
                completed == IV_G_BATCH_EXECUTIONS &&
                total_operation_us > 0ULL &&
                total_cycles > 0ULL &&
                work_valid;

            iv_g_recovery_batch_cleanup(&recovery);
            iv_g_partial_rekey_batch_cleanup(&rekey);

            ESP_LOGI(
                TAG,
                "IV_F_COMPUTATION_BATCH: "
                "device_id=%s, component=%s, "
                "batch_index=%u, "
                "whitening_probability=%.9g, "
                "recovery_depth=%u, "
                "requested_executions=%u, "
                "completed_executions=%u, "
                "failed_executions=%u, "
                "reconstructed_epochs=%" PRIu64 ", "
                "total_operation_us=%" PRIu64 ", "
                "total_cycles=%" PRIu64 ", "
                "configured_cpu_frequency_mhz=%u, "
                "computation_valid=%u, "
                "physical_energy_measurement_enabled=0, "
                "physical_energy_measurement_valid=0, "
                "live_session_commitment=0",
                CONFIG_DEVICE_ID,
                component,
                (unsigned int)batch,
                (double)probability,
                (unsigned int)recovery_depth,
                (unsigned int)IV_G_BATCH_EXECUTIONS,
                (unsigned int)completed,
                (unsigned int)failed_executions,
                reconstructed_epochs,
                total_operation_us,
                total_cycles,
                (unsigned int)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                (unsigned int)computation_valid
            );

            if (!computation_valid) {
                return -1;
            }
        }

        ESP_LOGI(
            TAG,
            "IV_F_COMPUTATION_CAMPAIGN_COMPLETE: "
            "device_id=%s, component=%s, "
            "completed_batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            component,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );
    }

    return 0;
}

#endif /* CONFIG_IV_G_IV_F_COMPUTATION_ONLY */

#if !defined(CONFIG_IV_G_IV_F_COMPUTATION_ONLY)

static int iv_g_run_iv_f_batches(void)
{
    static iv_g_recovery_batch_context_t recovery;

    static iv_g_partial_rekey_batch_context_t rekey;

    const iv_g_batch_callbacks_t recovery_callbacks = {

        .context = &recovery,

        .prepare = iv_g_recovery_batch_prepare,

        .execute = iv_g_recovery_batch_execute,

        .baseline = iv_g_recovery_batch_baseline,

        .cleanup = iv_g_recovery_batch_cleanup
    };

    const iv_g_batch_callbacks_t rekey_callbacks = {

        .context = &rekey,

        .prepare = iv_g_partial_rekey_batch_prepare,

        .execute = iv_g_partial_rekey_batch_execute,

        .baseline = iv_g_partial_rekey_batch_baseline,

        .cleanup = iv_g_partial_rekey_batch_cleanup
    };

    const char *const campaign_names[] = {

        "RECOVERY_HIGH",

        "RECOVERY_MEDIUM",

        "RECOVERY_LOW",

        "PARTIAL_REKEY_COMPUTATION"
    };

    const float probabilities[] = {

        IV_G_BATCH_WHITENING_HIGH,

        IV_G_BATCH_WHITENING_MEDIUM,

        IV_G_BATCH_WHITENING_LOW,

        IV_G_BATCH_WHITENING_LOW
    };

    iv_g_batch_snapshot_t initial_snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(
            &initial_snapshot) != 0 ||

        !initial_snapshot.valid ||

        energy_run_id == 0ULL ||

        initial_snapshot.energy_run_id !=
            energy_run_id) {

        ESP_LOGE(
            TAG,
            "IV-F requires valid physical energy monitoring"
        );

        return -1;
    }

    for (uint32_t campaign = 0U;
         campaign < 4U;
         ++campaign) {

        const bool recovery_campaign =
            campaign < 3U;

        const char *component =
            campaign_names[campaign];

        const float probability =
            probabilities[campaign];

        const uint32_t recovery_depth =
            recovery_campaign
                ? IV_G_RECOVERY_EXPERIMENT_DEPTH
                : 0U;

        const iv_g_batch_callbacks_t *callbacks =
            recovery_campaign
                ? &recovery_callbacks
                : &rekey_callbacks;

        ESP_LOGI(
            TAG,
            "IV_G_IV_F_CAMPAIGN_START: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "whitening_probability=%.9g, "
            "recovery_depth=%u, "
            "batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (double)probability,
            (unsigned int)recovery_depth,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );

        for (uint32_t batch_index = 0U;
             batch_index < IV_G_BATCH_REPETITIONS;
             ++batch_index) {

            recovery.completed_executions = 0U;

            recovery.reconstructed_epochs = 0ULL;

            recovery.total_replay_cycles = 0ULL;

            recovery.whitening_probability =
                probability;

            rekey.completed_executions = 0U;

            rekey.total_rekey_cycles = 0ULL;

            const uint64_t batch_attempt_id =
                (uint64_t)campaign *
                    IV_G_BATCH_REPETITIONS +
                (uint64_t)batch_index + 1ULL;

            const iv_g_batch_parameters_t parameters = {

                .operation =
                    recovery_campaign
                        ? IV_G_BATCH_RECOVERY_REPLAY
                        : IV_G_BATCH_PARTIAL_REKEY_COMPUTATION,

                .batch_index = batch_index,

                .requested_executions =
                    IV_G_BATCH_EXECUTIONS,

                .payload_bytes = 0U,

                .whitening_probability =
                    probability,

                .recovery_depth =
                    recovery_depth,

                .nominal_window_us =
                    IV_G_BATCH_NOMINAL_WINDOW_US
            };

            iv_g_batch_result_t result = {0};

            const int batch_status =
                iv_g_batch_execute_pair(
                    &parameters,
                    callbacks,
                    iv_g_batch_read_energy_snapshot,
                    &result
                );

            const int telemetry_status =
                iv_g_batch_emit_result(
                    CONFIG_DEVICE_ID,
                    energy_run_id,
                    batch_attempt_id,
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                    IV_G_BATCH_NOMINAL_SAMPLE_MS,
                    &result
                );

            const uint32_t completed_executions =
                recovery_campaign
                    ? recovery.completed_executions
                    : rekey.completed_executions;

            const uint64_t total_cycles =
                recovery_campaign
                    ? recovery.total_replay_cycles
                    : rekey.total_rekey_cycles;

            const uint64_t reconstructed_epochs =
                recovery_campaign
                    ? recovery.reconstructed_epochs
                    : 0ULL;

            const bool work_count_valid =
                recovery_campaign
                    ? reconstructed_epochs ==
                        (uint64_t)completed_executions *
                            recovery_depth
                    : reconstructed_epochs == 0ULL;

            const bool association_valid =

                batch_status == 0 &&

                telemetry_status == 0 &&

                result.valid &&

                result.normalization_valid &&

                result.baseline_comparable &&

                result.active.before.energy_run_id ==
                    energy_run_id &&

                result.active.after.energy_run_id ==
                    energy_run_id &&

                result.baseline.before.energy_run_id ==
                    energy_run_id &&

                result.baseline.after.energy_run_id ==
                    energy_run_id &&

                result.active.completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                total_cycles > 0ULL &&

                work_count_valid;

            ESP_LOGI(
                TAG,
                "IV_G_IV_F_BATCH_CYCLES: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "batch_attempt_id=%" PRIu64 ", "
                "batch_index=%u, "
                "component=%s, "
                "whitening_probability=%.9g, "
                "recovery_depth=%u, "
                "completed_executions=%u, "
                "reconstructed_epochs=%" PRIu64 ", "
                "total_cycles=%" PRIu64 ", "
                "configured_cpu_frequency_mhz=%u, "
                "association_valid=%u, "
                "nominal_protocol_compliant=%u, "
                "negative_net_energy=%u",
                CONFIG_DEVICE_ID,
                energy_run_id,
                batch_attempt_id,
                (unsigned int)batch_index,
                component,
                (double)probability,
                (unsigned int)recovery_depth,
                (unsigned int)completed_executions,
                reconstructed_epochs,
                total_cycles,
                (unsigned int)
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                (unsigned int)association_valid,
                (unsigned int)
                    result.nominal_protocol_compliant,
                (unsigned int)
                    result.negative_net_energy
            );

            if (!association_valid) {

                ESP_LOGE(
                    TAG,
                    "IV-F batch failed: "
                    "component=%s, batch_index=%u",
                    component,
                    (unsigned int)batch_index
                );

                iv_g_recovery_batch_cleanup(
                    &recovery
                );

                iv_g_partial_rekey_batch_cleanup(
                    &rekey
                );

                return -1;
            }
        }

        ESP_LOGI(
            TAG,
            "IV_G_IV_F_CAMPAIGN_COMPLETE: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "whitening_probability=%.9g, "
            "recovery_depth=%u, "
            "completed_batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (double)probability,
            (unsigned int)recovery_depth,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );
    }

    iv_g_recovery_batch_cleanup(&recovery);

    iv_g_partial_rekey_batch_cleanup(&rekey);

    return 0;
}

#endif /* Physical IV-F batch runner */

#endif


#if defined(CONFIG_IV_G_MODE_IV_D_BATCH)

/*
 * IV-D:
 * Complete forward cryptographic key-update experiment.
 *
 * Reuse the production operational-state transition.
 * Session initialization is excluded from measurement.
 * No live session or persistent state is modified.
 */
typedef struct {

    iv_a_operational_state_t state;

    uint8_t t_sess[32];

    float whitening_probability;

    bool initialized;

    uint32_t completed_executions;

    uint32_t whitening_selected_count;

    uint64_t total_update_cycles;

    uint64_t total_drbg_cycles;

    uint64_t total_auxiliary_cycles;

    uint64_t total_conditioning_cycles;

    uint64_t total_aes_cycles;

    uint64_t total_kdf_cycles;

} iv_g_key_update_batch_context_t;


static int iv_g_key_update_batch_prepare(void *opaque)
{
    iv_g_key_update_batch_context_t *context = opaque;

    if (context == NULL ||
        (context->whitening_probability != 0.0f &&
         context->whitening_probability != 0.5f &&
         context->whitening_probability != 1.0f)) {

        return -1;
    }

    uint8_t seed[32] = {0};

    uint8_t shared_secret[32] = {0};

    context->initialized = false;

    iv_a_operational_state_clear(&context->state);

    /*
     * Deterministic synthetic experimental inputs.
     * Identical starting inputs support comparison
     * between the three whitening configurations.
     */
    for (size_t i = 0; i < 32U; ++i) {

        seed[i] = (uint8_t)(i + 1U);

        shared_secret[i] =
            (uint8_t)(0x40U + i);

        context->t_sess[i] =
            (uint8_t)(0xA0U + i);
    }

    /*
     * Common epoch-zero initialization.
     * Runtime whitening is applied only during
     * subsequent measured forward transitions.
     */
    const int rc =
        iv_a_operational_state_initialize_initial(
            &context->state,
            seed,
            shared_secret,
            context->t_sess,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f
        );

    mbedtls_platform_zeroize(seed, sizeof(seed));

    mbedtls_platform_zeroize(
        shared_secret,
        sizeof(shared_secret)
    );

    if (rc != 0 ||
        !context->state.initialized ||
        !context->state.key_manager.initialized ||
        context->state.epoch != 0U ||
        context->state.key_manager.epoch != 0U) {

        iv_a_operational_state_clear(&context->state);

        return -1;
    }

    context->initialized = true;

    return 0;
}


static int iv_g_key_update_batch_add_cycles(
    uint64_t *accumulator,
    uint64_t value
)
{
    if (accumulator == NULL ||
        *accumulator > UINT64_MAX - value) {

        return -1;
    }

    *accumulator += value;

    return 0;
}


static int iv_g_key_update_batch_execute(
    void *opaque,
    uint32_t execution_index
)
{
    iv_g_key_update_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        !context->state.initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS ||
        execution_index != context->completed_executions ||
        context->state.epoch != execution_index ||
        context->state.key_manager.epoch != execution_index) {

        return -1;
    }

    const uint64_t next_epoch =
        (uint64_t)execution_index + 1U;

    iv_g_key_component_measurement_t measurement = {0};

    iv_g_cycle_stamp_t stamp = {0};

    /*
     * Complete production cryptographic key update.
     */
    iv_g_cycle_begin(&stamp);

    const int rc =
        iv_a_operational_state_advance_measured(
            &context->state,
            context->t_sess,
            CONFIG_DEVICE_ID,
            context->whitening_probability,
            &measurement
        );

    const iv_g_cycle_result_t total =
        iv_g_cycle_end(&stamp);

    if (rc != 0 ||
        !context->state.initialized ||
        !context->state.key_manager.initialized ||
        context->state.epoch != next_epoch ||
        context->state.key_manager.epoch != next_epoch ||
        !iv_g_cycle_result_valid(&total) ||
        total.cycles <= 0) {

        goto failure;
    }

    /*
     * Validate actual whitening outcome.
     */
    const int selected =
        measurement.whitening_decision;

    if ((selected != 0 && selected != 1) ||
        selected !=
            (int)context->state.whitening_applied ||
        selected != measurement.whitening.aes_selected ||
        (context->whitening_probability == 0.0f &&
         selected != 0) ||
        (context->whitening_probability == 1.0f &&
         selected != 1)) {

        goto failure;
    }

    /*
     * Mandatory runtime cryptographic components.
     */
    const iv_g_cycle_result_t *const mandatory[] = {

        &measurement.drbg_cycles,

        &measurement.auxiliary_cycles,

        &measurement.conditioning_cycles,

        &measurement.temporary_kdf_cycles,

        &measurement.session_kdf_cycles,

        &measurement.operational_kdf_cycles
    };

    for (size_t i = 0U;
         i < sizeof(mandatory) / sizeof(mandatory[0]);
         ++i) {

        if (!iv_g_cycle_result_valid(mandatory[i]) ||
            mandatory[i]->cycles <= 0) {

            goto failure;
        }
    }

    uint64_t kdf_cycles = 0U;

    if (iv_g_key_update_batch_add_cycles(
            &kdf_cycles,
            (uint64_t)
                measurement.temporary_kdf_cycles.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &kdf_cycles,
            (uint64_t)
                measurement.session_kdf_cycles.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &kdf_cycles,
            (uint64_t)
                measurement.operational_kdf_cycles.cycles
        ) != 0) {

        goto failure;
    }

    /*
     * AES accounting follows the production boundary:
     * AES key setup plus AES-CTR execution.
     */
    uint64_t aes_cycles = 0U;

    if (selected == 1) {

        if (measurement.whitening.aes_success != 1 ||

            !iv_g_cycle_result_valid(
                &measurement.whitening.aes_key_setup_cycles
            ) ||

            !iv_g_cycle_result_valid(
                &measurement.whitening.aes_ctr_cycles
            ) ||

            measurement.whitening.aes_key_setup_cycles.cycles
                <= 0 ||

            measurement.whitening.aes_ctr_cycles.cycles
                <= 0) {

            goto failure;
        }

        if (iv_g_key_update_batch_add_cycles(
                &aes_cycles,
                (uint64_t)
                    measurement.whitening
                        .aes_key_setup_cycles.cycles
            ) != 0 ||

            iv_g_key_update_batch_add_cycles(
                &aes_cycles,
                (uint64_t)
                    measurement.whitening
                        .aes_ctr_cycles.cycles
            ) != 0) {

            goto failure;
        }
    }

    /*
     * Preserve measured component counts separately
     * from complete key-update processor cycles.
     */
    if (iv_g_key_update_batch_add_cycles(
            &context->total_update_cycles,
            (uint64_t)total.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &context->total_drbg_cycles,
            (uint64_t)measurement.drbg_cycles.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &context->total_auxiliary_cycles,
            (uint64_t)measurement.auxiliary_cycles.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &context->total_conditioning_cycles,
            (uint64_t)measurement.conditioning_cycles.cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &context->total_aes_cycles,
            aes_cycles
        ) != 0 ||

        iv_g_key_update_batch_add_cycles(
            &context->total_kdf_cycles,
            kdf_cycles
        ) != 0) {

        goto failure;
    }

    context->whitening_selected_count +=
        (uint32_t)selected;

    ++context->completed_executions;

    return 0;

failure:

    context->initialized = false;

    return -1;
}


static int iv_g_key_update_batch_baseline(
    void *opaque,
    uint32_t execution_index
)
{
    iv_g_key_update_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {

        return -1;
    }

    /*
     * Idle baseline: no cryptographic state advancement.
     */
    return 0;
}


static void iv_g_key_update_batch_cleanup(void *opaque)
{
    iv_g_key_update_batch_context_t *context = opaque;

    if (context == NULL) {
        return;
    }

    iv_a_operational_state_clear(&context->state);

    mbedtls_platform_zeroize(
        context->t_sess,
        sizeof(context->t_sess)
    );

    context->initialized = false;

    /*
     * Retain non-secret experimental counters
     * for batch result telemetry.
     */
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_D_BATCH)

/*
 * IV-D experimental campaigns:
 *
 * 0: Combined KDF calibration.
 * 1: Complete key update, HIGH whitening.
 * 2: Complete key update, MEDIUM whitening.
 * 3: Complete key update, LOW whitening.
 *
 * All campaigns reuse the shared physical energy
 * measurement engine and production cryptographic APIs.
 */
static int iv_g_run_iv_d_batches(void)
{
    iv_g_kdf_batch_context_t kdf = {0};

    iv_g_key_update_batch_context_t update = {0};

    const iv_g_batch_callbacks_t kdf_callbacks = {

        .context = &kdf,

        .prepare = iv_g_kdf_batch_prepare,

        .execute = iv_g_kdf_batch_execute,

        .baseline = iv_g_kdf_batch_baseline,

        .cleanup = iv_g_kdf_batch_cleanup
    };

    const iv_g_batch_callbacks_t update_callbacks = {

        .context = &update,

        .prepare = iv_g_key_update_batch_prepare,

        .execute = iv_g_key_update_batch_execute,

        .baseline = iv_g_key_update_batch_baseline,

        .cleanup = iv_g_key_update_batch_cleanup
    };

    const char *const campaign_names[] = {

        "COMBINED_KDF",

        "KEY_UPDATE_HIGH",

        "KEY_UPDATE_MEDIUM",

        "KEY_UPDATE_LOW"
    };

    const float probabilities[] = {

        IV_G_BATCH_WHITENING_LOW,

        IV_G_BATCH_WHITENING_HIGH,

        IV_G_BATCH_WHITENING_MEDIUM,

        IV_G_BATCH_WHITENING_LOW
    };

    iv_g_batch_snapshot_t initial_snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(
            &initial_snapshot) != 0 ||

        !initial_snapshot.valid ||

        initial_snapshot.energy_run_id != energy_run_id ||

        energy_run_id == 0ULL) {

        ESP_LOGE(
            TAG,
            "IV-D requires valid physical energy monitoring"
        );

        return -1;
    }

    for (uint32_t campaign = 0U;
         campaign < 4U;
         ++campaign) {

        const bool kdf_campaign = campaign == 0U;

        const char *component =
            campaign_names[campaign];

        const float probability =
            probabilities[campaign];

        const iv_g_batch_callbacks_t *callbacks =
            kdf_campaign
                ? &kdf_callbacks
                : &update_callbacks;

        ESP_LOGI(
            TAG,
            "IV_G_IV_D_CAMPAIGN_START: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "whitening_probability=%.9g, "
            "batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (double)probability,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );

        for (uint32_t batch_index = 0U;
             batch_index < IV_G_BATCH_REPETITIONS;
             ++batch_index) {

            /*
             * Reset experimental counters before
             * each independent batch pair.
             */
            kdf.completed_executions = 0U;

            kdf.total_temporary_kdf_cycles = 0ULL;

            kdf.total_session_kdf_cycles = 0ULL;

            kdf.total_operational_kdf_cycles = 0ULL;

            kdf.total_kdf_cycles = 0ULL;

            update.completed_executions = 0U;

            update.whitening_selected_count = 0U;

            update.total_update_cycles = 0ULL;

            update.total_drbg_cycles = 0ULL;

            update.total_auxiliary_cycles = 0ULL;

            update.total_conditioning_cycles = 0ULL;

            update.total_aes_cycles = 0ULL;

            update.total_kdf_cycles = 0ULL;

            update.whitening_probability =
                probability;

            /*
             * Unique attempt identifiers within
             * the current physical energy run.
             */
            const uint64_t batch_attempt_id =
                (uint64_t)campaign *
                    IV_G_BATCH_REPETITIONS +
                (uint64_t)batch_index + 1ULL;

            const iv_g_batch_parameters_t parameters = {

                .operation =
                    kdf_campaign
                        ? IV_G_BATCH_COMBINED_KDF
                        : IV_G_BATCH_COMPLETE_KEY_UPDATE,

                .batch_index = batch_index,

                .requested_executions =
                    IV_G_BATCH_EXECUTIONS,

                .payload_bytes = 0U,

                .whitening_probability = probability,

                .recovery_depth = 0U,

                .nominal_window_us =
                    IV_G_BATCH_NOMINAL_WINDOW_US
            };

            iv_g_batch_result_t result = {0};

            const int batch_status =
                iv_g_batch_execute_pair(
                    &parameters,
                    callbacks,
                    iv_g_batch_read_energy_snapshot,
                    &result
                );

            const int telemetry_status =
                iv_g_batch_emit_result(
                    CONFIG_DEVICE_ID,
                    energy_run_id,
                    batch_attempt_id,
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                    IV_G_BATCH_NOMINAL_SAMPLE_MS,
                    &result
                );

            const uint32_t completed_executions =
                kdf_campaign
                    ? kdf.completed_executions
                    : update.completed_executions;

            const uint64_t total_cycles =
                kdf_campaign
                    ? kdf.total_kdf_cycles
                    : update.total_update_cycles;

            const uint64_t kdf_cycles =
                kdf_campaign
                    ? kdf.total_kdf_cycles
                    : update.total_kdf_cycles;

            bool component_cycles_valid = false;

            bool whitening_valid = true;

            if (kdf_campaign) {

                uint64_t combined = 0ULL;

                component_cycles_valid =

                    kdf.total_temporary_kdf_cycles > 0ULL &&

                    kdf.total_session_kdf_cycles > 0ULL &&

                    kdf.total_operational_kdf_cycles > 0ULL &&

                    iv_g_key_update_batch_add_cycles(
                        &combined,
                        kdf.total_temporary_kdf_cycles
                    ) == 0 &&

                    iv_g_key_update_batch_add_cycles(
                        &combined,
                        kdf.total_session_kdf_cycles
                    ) == 0 &&

                    iv_g_key_update_batch_add_cycles(
                        &combined,
                        kdf.total_operational_kdf_cycles
                    ) == 0 &&

                    combined == kdf.total_kdf_cycles;

            } else {

                component_cycles_valid =

                    update.total_update_cycles > 0ULL &&

                    update.total_drbg_cycles > 0ULL &&

                    update.total_auxiliary_cycles > 0ULL &&

                    update.total_conditioning_cycles > 0ULL &&

                    update.total_kdf_cycles > 0ULL;

                whitening_valid =

                    update.whitening_selected_count <=
                        completed_executions &&

                    (
                        (
                            update.whitening_selected_count == 0U &&
                            update.total_aes_cycles == 0ULL
                        )
                        ||
                        (
                            update.whitening_selected_count > 0U &&
                            update.total_aes_cycles > 0ULL
                        )
                    );

                if (probability ==
                        IV_G_BATCH_WHITENING_HIGH) {

                    whitening_valid =

                        whitening_valid &&

                        update.whitening_selected_count ==
                            completed_executions;
                }

                if (probability ==
                        IV_G_BATCH_WHITENING_LOW) {

                    whitening_valid =

                        whitening_valid &&

                        update.whitening_selected_count == 0U;
                }
            }

            const bool association_valid =

                batch_status == 0 &&

                telemetry_status == 0 &&

                result.valid &&

                result.normalization_valid &&

                result.baseline_comparable &&

                result.active.before.energy_run_id ==
                    energy_run_id &&

                result.active.after.energy_run_id ==
                    energy_run_id &&

                result.baseline.before.energy_run_id ==
                    energy_run_id &&

                result.baseline.after.energy_run_id ==
                    energy_run_id &&

                result.active.completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                total_cycles > 0ULL &&

                component_cycles_valid &&

                whitening_valid;

            ESP_LOGI(
                TAG,
                "IV_G_IV_D_BATCH_CYCLES: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "batch_attempt_id=%" PRIu64 ", "
                "batch_index=%u, "
                "component=%s, "
                "whitening_probability=%.9g, "
                "completed_executions=%u, "
                "whitening_selected_count=%u, "
                "total_cycles=%" PRIu64 ", "
                "temporary_kdf_cycles=%" PRIu64 ", "
                "session_kdf_cycles=%" PRIu64 ", "
                "operational_kdf_cycles=%" PRIu64 ", "
                "kdf_cycles=%" PRIu64 ", "
                "drbg_cycles=%" PRIu64 ", "
                "auxiliary_cycles=%" PRIu64 ", "
                "conditioning_cycles=%" PRIu64 ", "
                "aes_cycles=%" PRIu64 ", "
                "configured_cpu_frequency_mhz=%u, "
                "association_valid=%u, "
                "nominal_protocol_compliant=%u, "
                "negative_net_energy=%u",
                CONFIG_DEVICE_ID,
                energy_run_id,
                batch_attempt_id,
                (unsigned int)batch_index,
                component,
                (double)probability,
                (unsigned int)completed_executions,
                (unsigned int)
                    update.whitening_selected_count,
                total_cycles,
                kdf.total_temporary_kdf_cycles,
                kdf.total_session_kdf_cycles,
                kdf.total_operational_kdf_cycles,
                kdf_cycles,
                update.total_drbg_cycles,
                update.total_auxiliary_cycles,
                update.total_conditioning_cycles,
                update.total_aes_cycles,
                (unsigned int)
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                (unsigned int)association_valid,
                (unsigned int)
                    result.nominal_protocol_compliant,
                (unsigned int)
                    result.negative_net_energy
            );

            if (!association_valid) {

                ESP_LOGE(
                    TAG,
                    "IV-D batch failed: "
                    "component=%s, batch_index=%u",
                    component,
                    (unsigned int)batch_index
                );

                iv_g_kdf_batch_cleanup(&kdf);

                iv_g_key_update_batch_cleanup(&update);

                return -1;
            }
        }

        ESP_LOGI(
            TAG,
            "IV_G_IV_D_CAMPAIGN_COMPLETE: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "component=%s, "
            "whitening_probability=%.9g, "
            "completed_batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            component,
            (double)probability,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );
    }

    iv_g_kdf_batch_cleanup(&kdf);

    iv_g_key_update_batch_cleanup(&update);

    return 0;
}

#endif


static void device_protocol_task(void *arg)
{
    (void)arg;

    while (1) {

        set_runtime_sync_state(
            IV_G_SYNC_UNSYNC,
            "new connection lifecycle");

        if (connect_to_server() != 0) {
            ESP_LOGW(TAG, "Server connection failed; retrying");
            vTaskDelay(pdMS_TO_TICKS(3000));
            continue;
        }

        active_mac_key = NULL;

        /* Recover pending IV-E state before fresh IV-A session establishment. */
        int recovery_status = restore_iv_e_reboot_state();
        if (recovery_status != 1) {
            ESP_LOGE(TAG,
                     "Unexpected persistent recovery status=%d; refusing application traffic",
                     recovery_status);
            goto session_failure;
        }

        uint64_t session_counter = 0U;
        iv_a_pending_session_t task_pending = {0};
        esp_err_t task_pending_status =
            iv_a_load_pending_session(&task_pending);

        if (task_pending_status == ESP_OK) {
            session_counter = task_pending.device_session_counter;
            ESP_LOGI(TAG, "Resuming persisted session request");

        } else if (task_pending_status == ESP_ERR_NVS_NOT_FOUND) {
            esp_err_t due_status =
                iv_a_load_session_due(&session_counter);

            if (due_status == ESP_ERR_NVS_NOT_FOUND) {
                if (perform_iv_a_registration(&session_counter) != 0) {
                    ESP_LOGE(TAG, "IV-A registration failed");
                    mbedtls_platform_zeroize(&task_pending,
                                             sizeof(task_pending));
                    goto session_failure;
                }
            } else if (due_status != ESP_OK || session_counter == 0U) {
                ESP_LOGE(TAG, "Could not recover session_due: %s",
                         esp_err_to_name(due_status));
                mbedtls_platform_zeroize(&task_pending,
                                         sizeof(task_pending));
                goto session_failure;
            } else {
                ESP_LOGI(TAG, "Resuming session after registration");
            }
        } else {
            ESP_LOGE(TAG, "Pending session state is invalid: %s",
                     esp_err_to_name(task_pending_status));
            mbedtls_platform_zeroize(&task_pending,
                                     sizeof(task_pending));
            goto session_failure;
        }

        mbedtls_platform_zeroize(&task_pending, sizeof(task_pending));

        /*
         * IV-G(c): Measure authenticated session establishment.
         *
         * The measurement includes cryptographic processing,
         * communication, server response delays and persistent
         * session-state commitment.
         *
         * Instrumentation must not modify the protocol result
         * or its existing failure-handling procedure.
         */
        iv_g_operation_measurement_t session_measurement = {0};

        /*
         * Record internal byte-addressable heap observations.
         * The minimum-free value is a boot-lifetime low watermark,
         * not an isolated session-specific allocation peak.
         */

        const uint32_t session_heap_caps =
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

        const size_t session_heap_total =
            heap_caps_get_total_size(session_heap_caps);

        const size_t session_heap_free_before =
            heap_caps_get_free_size(session_heap_caps);

        const size_t session_heap_min_before =
            heap_caps_get_minimum_free_size(session_heap_caps);

        iv_g_operation_measurement_begin(
            &session_measurement
        );

        const int session_establishment_result =
            perform_iv_a_session_establishment(
                session_counter
            );

        iv_g_operation_measurement_end(
            &session_measurement,
            "SESSION_ESTABLISHMENT",
            session_establishment_result
        );

        const size_t session_heap_free_after =
            heap_caps_get_free_size(session_heap_caps);

        const size_t session_heap_min_after =
            heap_caps_get_minimum_free_size(session_heap_caps);

        const bool session_heap_valid =
            session_heap_total > 0U &&
            session_heap_free_before <= session_heap_total &&
            session_heap_free_after <= session_heap_total &&
            session_heap_min_before <= session_heap_free_before &&
            session_heap_min_after <= session_heap_free_after &&
            session_heap_min_after <= session_heap_min_before;

        const size_t session_heap_peak_upper_bound =
            session_heap_valid
                ? session_heap_total - session_heap_min_after
                : 0U;

        ESP_LOGI(
            TAG,
            "IV_G_SESSION_HEAP_OBSERVATION: "
            "device_id=%s, "
            "boot_counter=%" PRIu64 ", "
            "session_counter=%" PRIu64 ", "
            "energy_run_id=%" PRIu64 ", "
            "operation_result=%d, "
            "heap_total_bytes=%zu, "
            "heap_free_before_bytes=%zu, "
            "heap_free_after_bytes=%zu, "
            "heap_min_before_bytes=%zu, "
            "heap_min_after_bytes=%zu, "
            "boot_peak_heap_upper_bound_bytes=%zu, "
            "new_low_watermark=%u, "
            "heap_measurement_valid=%u, "
            "isolated_operation_peak_valid=0",
            CONFIG_DEVICE_ID,
            boot_counter,
            session_counter,
            energy_run_id,
            session_establishment_result,
            session_heap_total,
            session_heap_free_before,
            session_heap_free_after,
            session_heap_min_before,
            session_heap_min_after,
            session_heap_peak_upper_bound,
            (unsigned)(
                session_heap_min_after <
                session_heap_min_before
            ),
            (unsigned)session_heap_valid
        );

        if (session_establishment_result != 0) {
            ESP_LOGE(TAG, "IV-A session establishment failed");
            goto session_failure;
        }

        if (!iv_a_bootstrap_ready || !iv_a_operational_state_ready) {
            ESP_LOGE(TAG, "IV-A/IV-D live session state is unavailable");
            goto session_failure;
        }

        /*
         * Initialize local accounting after authenticated
         * session establishment.
         *
         * Recovery allowances are subsequently obtained
         * from authenticated controller interval snapshots.
         * There is no fixed five-attempt session ceiling.
         */
        iv_a_recovery_init(&iv_a_recovery_state);
        iv_a_recovery_state.current_epoch =
            iv_a_operational_state.epoch;
        iv_a_recovery_state_ready = true;

        /*
         * Reconcile the authenticated device epoch with the server
         * before creating the application data plane.
         *
         * A successful IV-D replay or IV-E partial rekey updates the
         * operational state first. The data plane then reserves a fresh
         * sequence and initializes against that resulting state.
         */
        /*
         * No runtime configuration has been accepted for
         * this newly established authenticated session.
         *
         * Persistent controller budget enforcement remains
         * authoritative across session establishment.
         */
        if (perform_iv_a_authenticated_recovery(0U) != 0) {
            ESP_LOGE(TAG,
                     "Authenticated epoch synchronization/recovery failed; "
                     "application traffic remains disabled");
            goto session_failure;
        }

        iv_a_recovery_state.current_epoch =
            iv_a_operational_state.epoch;

        iv_a_recovery_state.target_epoch =
            iv_a_operational_state.epoch;

        if (!iv_a_session_keys_ready ||
            !iv_a_bootstrap_ready ||
            !iv_a_operational_state_ready ||
            !iv_a_operational_state.initialized ||
            !iv_a_recovery_state_ready ||
            iv_a_recovery_state.recovery_in_progress) {

            ESP_LOGE(TAG,
                     "Authenticated recovery did not establish usable state");
            goto session_failure;
        }

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (experimental_udp_fd >= 0) {
            ESP_LOGE(
                TAG,
                "Unexpected retained experimental UDP socket"
            );
            goto session_failure;
        }

        experimental_udp_fd =
            iv_g_connect_experimental_udp();

        if (experimental_udp_fd < 0) {
            ESP_LOGE(
                TAG,
                "Experimental UDP socket initialization failed"
            );
            goto session_failure;
        }

#endif

        set_runtime_sync_state(
            IV_G_SYNC_SYNCED,
            "authenticated epoch reconciliation completed");

        ESP_LOGI(TAG,
                 "IV-A/IV-D session synchronized at epoch=%" PRIu64
                 "; starting authenticated initial configuration exchange",
                 iv_a_operational_state.epoch);

        const int data_plane_result =
            run_application_data_plane();

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (data_plane_result ==
            IV_G_DATA_PLANE_EXPERIMENT_COMPLETE) {

            iv_g_cleanup_authenticated_session();

#if IV_G_CONTROLLED_ENERGY_ENABLED

            /*
             * Final device-wide internal heap observation.
             * The minimum-free heap is a boot-lifetime
             * watermark, not an isolated cryptographic peak.
             *
             * Physical energy validity is independent of
             * the heap measurement validity.
             */

            const uint32_t controlled_heap_caps =
                MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

            const size_t controlled_heap_total =
                heap_caps_get_total_size(
                    controlled_heap_caps
                );

            const size_t controlled_heap_free =
                heap_caps_get_free_size(
                    controlled_heap_caps
                );

            const size_t controlled_heap_minimum =
                heap_caps_get_minimum_free_size(
                    controlled_heap_caps
                );

            const int64_t controlled_heap_observed_at_us =
                esp_timer_get_time();

            const bool controlled_heap_valid =
                controlled_heap_total > 0U &&
                controlled_heap_free <= controlled_heap_total &&
                controlled_heap_minimum <= controlled_heap_free &&
                controlled_heap_observed_at_us > 0 &&
                boot_counter > 0U;

            const size_t controlled_heap_upper_bound =
                controlled_heap_valid
                    ? controlled_heap_total -
                        controlled_heap_minimum
                    : 0U;

            ESP_LOGI(
                TAG,
                "IV_G_CONTROLLED_FINAL_HEAP: "
                "device_id=%s, "
                "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                "controlled_initial_energy_percent=%u, "
                "controlled_energy_mode=dynamic, "
                "controlled_energy_schedule=90:50:20, "
                "controlled_energy_stage_duration_s=300, "
                "controlled_energy_total_duration_s=900, "
#else
                "controlled_energy_percent=%u, "
#endif
                "energy_input_source=controlled, "
                "physical_energy_measurement_valid=0, "
                "observed_at_us=%" PRId64 ", "
                "heap_total_bytes=%zu, "
                "heap_free_bytes=%zu, "
                "heap_minimum_free_bytes=%zu, "
                "boot_peak_heap_upper_bound_bytes=%zu, "
                "heap_measurement_valid=%u, "
                "heap_scope=boot_to_protocol_cleanup, "
                "isolated_operation_peak_valid=0",
                CONFIG_DEVICE_ID,
                (uint64_t)boot_counter,
                (unsigned int)IV_G_INITIAL_ENERGY_PERCENT,
                controlled_heap_observed_at_us,
                controlled_heap_total,
                controlled_heap_free,
                controlled_heap_minimum,
                controlled_heap_upper_bound,
                (unsigned int)controlled_heap_valid
            );

#endif


            /*
             * No further key-update submissions are possible
             * from this terminating protocol task.
             */
#if IV_G_CONTROLLED_ENERGY_ENABLED
            ESP_LOGI(
                TAG,
                "IV_G_CONTROLLED_RESULT_IDENTITY: "
                "record_type=IV_E_EXPERIMENT_TRANSPORT_STOPPED, "
                "device_id=%s, "
                "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                "controlled_initial_energy_percent=%u, "
                "controlled_energy_mode=dynamic, "
                "controlled_energy_schedule=90:50:20, "
                "controlled_energy_stage_duration_s=300, "
                "controlled_energy_total_duration_s=900, "
#else
                "controlled_energy_percent=%u, "
#endif
                "energy_input_source=controlled, "
                "physical_energy_measurement_valid=0",
                CONFIG_DEVICE_ID,
                (uint64_t)(boot_counter),
                (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
            );
#endif

            ESP_LOGI(
                TAG,
                "IV_E_EXPERIMENT_TRANSPORT_STOPPED: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "source_start_us=%" PRId64 ", "
                "configured_duration_s=%u, "
                "transport_stopped_at_us=%" PRId64 ", "
                "reconnection_disabled=1",
                CONFIG_DEVICE_ID,
                energy_run_id,
                application_source_start_us,
                (unsigned int)
                    CONFIG_IV_G_EXPERIMENTAL_DURATION_S,
                esp_timer_get_time()
            );

            iv_g_key_telemetry_request_finalization(
                energy_run_id,
                iv_g_key_update_attempt_count,
                iv_g_key_update_commit_count,
                iv_g_key_update_failure_count
            );

            vTaskDelete(NULL);
            return;
        }

#endif

        if (data_plane_result != 0) {
            ESP_LOGW(TAG, "Application data plane stopped; reconnecting");
        }

session_failure:
        iv_g_cleanup_authenticated_session();

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        const int64_t failure_deadline_us =
            iv_g_experimental_deadline_us();

        if (
            failure_deadline_us <= 0 ||
            esp_timer_get_time() >= failure_deadline_us
        ) {

#if IV_G_CONTROLLED_ENERGY_ENABLED
            ESP_LOGI(
                TAG,
                "IV_G_CONTROLLED_RESULT_IDENTITY: "
                "record_type=IV_E_EXPERIMENT_INCOMPLETE, "
                "device_id=%s, "
                "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                "controlled_initial_energy_percent=%u, "
                "controlled_energy_mode=dynamic, "
                "controlled_energy_schedule=90:50:20, "
                "controlled_energy_stage_duration_s=300, "
                "controlled_energy_total_duration_s=900, "
#else
                "controlled_energy_percent=%u, "
#endif
                "energy_input_source=controlled, "
                "physical_energy_measurement_valid=0",
                CONFIG_DEVICE_ID,
                (uint64_t)(boot_counter),
                (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
            );
#endif

            ESP_LOGE(
                TAG,
                "IV_E_EXPERIMENT_INCOMPLETE: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "source_start_us=%" PRId64 ", "
                "observation_end_us=%" PRId64 ", "
                "stopped_at_us=%" PRId64 ", "
                "reason=connection_failure_at_deadline, "
                "experiment_valid=0",
                CONFIG_DEVICE_ID,
                energy_run_id,
                application_source_start_us,
                failure_deadline_us,
                esp_timer_get_time()
            );

            vTaskDelete(NULL);
            return;
        }

#endif

        vTaskDelay(pdMS_TO_TICKS(3000));

#if defined(CONFIG_IV_G_EXPERIMENTAL_UDP)

        if (esp_timer_get_time() >= failure_deadline_us) {

#if IV_G_CONTROLLED_ENERGY_ENABLED
            ESP_LOGI(
                TAG,
                "IV_G_CONTROLLED_RESULT_IDENTITY: "
                "record_type=IV_E_EXPERIMENT_INCOMPLETE, "
                "device_id=%s, "
                "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
                "controlled_initial_energy_percent=%u, "
                "controlled_energy_mode=dynamic, "
                "controlled_energy_schedule=90:50:20, "
                "controlled_energy_stage_duration_s=300, "
                "controlled_energy_total_duration_s=900, "
#else
                "controlled_energy_percent=%u, "
#endif
                "energy_input_source=controlled, "
                "physical_energy_measurement_valid=0",
                CONFIG_DEVICE_ID,
                (uint64_t)(boot_counter),
                (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
            );
#endif

            ESP_LOGE(
                TAG,
                "IV_E_EXPERIMENT_INCOMPLETE: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "source_start_us=%" PRId64 ", "
                "observation_end_us=%" PRId64 ", "
                "stopped_at_us=%" PRId64 ", "
                "reason=deadline_during_reconnection_delay, "
                "experiment_valid=0",
                CONFIG_DEVICE_ID,
                energy_run_id,
                application_source_start_us,
                failure_deadline_us,
                esp_timer_get_time()
            );

            vTaskDelete(NULL);
            return;
        }

#endif
    }
}

/*
 * Reconcile persistent cryptographic transactions independently
 * of physical energy-accounting availability.
 *
 * This task must not establish a network connection, activate
 * an operational session, or authorize application traffic.
 */
static void persistent_recovery_only_task(void *arg)
{
    (void)arg;

    const int recovery_status =
        restore_iv_e_reboot_state();

    if (recovery_status != 1) {
        ESP_LOGE(
            TAG,
            "Local persistent reconciliation failed: status=%d",
            recovery_status
        );
    } else {
        ESP_LOGI(
            TAG,
            "Local persistent reconciliation completed; "
            "fresh authenticated session remains required"
        );
    }

    iv_a_bootstrap_ready = false;
    iv_a_operational_state_ready = false;

    ESP_LOGW(
        TAG,
        "Operational startup remains disabled: "
        "valid physical energy accounting required"
    );

    vTaskDelete(NULL);
}


static void start_persistent_recovery_only(void)
{
    ESP_ERROR_CHECK(iv_a_initialize(&boot_counter));

    ESP_LOGI(
        TAG,
        "Persistent boot/session counter: %llu",
        (unsigned long long)boot_counter
    );

    iv_a_bootstrap_ready = false;
    iv_a_operational_state_ready = false;

    if (xTaskCreate(
            persistent_recovery_only_task,
            "persistent_recovery",
            8192,
            NULL,
            5,
            NULL) != pdPASS) {

        ESP_LOGE(
            TAG,
            "Could not create local persistent recovery task"
        );
    }
}



#if defined(CONFIG_IV_G_MODE_IV_A_BATCH)

/*
 * Exclusive IV-A experimental execution task.
 *
 * The normal application protocol task must not run
 * concurrently with this experimental campaign.
 */
static void iv_g_live_session_experiment_task(void *arg)
{
    (void)arg;

    ESP_LOGI(
        TAG,
        "IV_G_LIVE_SESSION_CAMPAIGN_START: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "batches=%u, "
        "executions_per_batch=%u",
        CONFIG_DEVICE_ID,
        energy_run_id,
        (unsigned)IV_G_BATCH_REPETITIONS,
        (unsigned)IV_G_BATCH_EXECUTIONS
    );

    const int result =
        iv_g_run_live_session_batches();

    iv_g_cleanup_authenticated_session();

    ESP_LOGI(
        TAG,
        "IV_G_LIVE_SESSION_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Never fall back to normal operational execution
     * after an experimental campaign.
     */
    vTaskDelete(NULL);
}

#endif


#if defined(CONFIG_IV_G_MODE_IV_B_BATCH)

static void iv_g_drbg_experiment_task(void *arg)
{
    (void)arg;

    const int result = iv_g_run_drbg_batches();

    ESP_LOGI(
        TAG,
        "IV_G_DRBG_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Do not activate operational communication
     * after completing the calibration campaign.
     */
    vTaskDelete(NULL);
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_C_BATCH)

static void iv_g_iv_c_experiment_task(void *arg)
{
    (void)arg;

    const int result = iv_g_run_iv_c_batches();

    ESP_LOGI(
        TAG,
        "IV_G_IV_C_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Do not activate operational communication
     * after completing the calibration campaigns.
     */
    vTaskDelete(NULL);
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_D_BATCH)

static void iv_g_iv_d_experiment_task(void *arg)
{
    (void)arg;

    const int result = iv_g_run_iv_d_batches();

    ESP_LOGI(
        TAG,
        "IV_G_IV_D_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Do not activate operational communication
     * after completing the IV-D campaigns.
     */
    vTaskDelete(NULL);
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_E_BATCH)

#define IV_G_IV_E_MAX_PAYLOAD IV_G_BATCH_PAYLOAD_3

#define IV_G_IV_E_MAX_PACKET \
    (IV_A_PACKET_HEADER_SIZE + \
     IV_G_IV_E_MAX_PAYLOAD + \
     IV_A_AEAD_TAG_SIZE)

typedef struct {

    iv_g_batch_operation_t operation;

    uint32_t payload_bytes;

    iv_a_operational_state_t state;

    iv_a_packet_context_t packet_context;

    uint8_t plaintext[IV_G_IV_E_MAX_PAYLOAD];

    uint8_t decrypted[IV_G_IV_E_MAX_PAYLOAD];

    uint8_t packet[IV_G_IV_E_MAX_PACKET];

    uint8_t ack[IV_A_ACK_MAX_SIZE];

    /*
     * Prepare authenticated inputs outside the
     * measured decryption/verification window.
     */

    uint8_t *prepared_packets;

    uint8_t *prepared_acks;

    size_t prepared_packet_stride;

    size_t prepared_packets_capacity;

    size_t prepared_acks_capacity;

    size_t prepared_packet_lengths
        [IV_G_BATCH_EXECUTIONS];

    size_t prepared_ack_lengths
        [IV_G_BATCH_EXECUTIONS];

    uint32_t completed_executions;

    uint64_t total_operation_cycles;

    uint64_t total_processed_payload_bytes;

    bool initialized;

} iv_g_iv_e_batch_context_t;


static void iv_g_iv_e_batch_cleanup(void *opaque)
{
    iv_g_iv_e_batch_context_t *context =
        (iv_g_iv_e_batch_context_t *)opaque;

    if (context == NULL) {
        return;
    }

    iv_a_operational_state_clear(&context->state);

    mbedtls_platform_zeroize(
        &context->packet_context,
        sizeof(context->packet_context)
    );

    mbedtls_platform_zeroize(
        context->plaintext,
        sizeof(context->plaintext)
    );

    mbedtls_platform_zeroize(
        context->decrypted,
        sizeof(context->decrypted)
    );

    mbedtls_platform_zeroize(
        context->packet,
        sizeof(context->packet)
    );

    mbedtls_platform_zeroize(
        context->ack,
        sizeof(context->ack)
    );

    if (context->prepared_packets != NULL) {

        mbedtls_platform_zeroize(
            context->prepared_packets,
            context->prepared_packets_capacity
        );

        free(context->prepared_packets);

        context->prepared_packets = NULL;
    }

    if (context->prepared_acks != NULL) {

        mbedtls_platform_zeroize(
            context->prepared_acks,
            context->prepared_acks_capacity
        );

        free(context->prepared_acks);

        context->prepared_acks = NULL;
    }

    context->prepared_packet_stride = 0U;

    context->prepared_packets_capacity = 0U;

    context->prepared_acks_capacity = 0U;

    memset(
        context->prepared_packet_lengths,
        0,
        sizeof(context->prepared_packet_lengths)
    );

    memset(
        context->prepared_ack_lengths,
        0,
        sizeof(context->prepared_ack_lengths)
    );

    context->initialized = false;
}


static int iv_g_iv_e_batch_prepare(void *opaque)
{
    iv_g_iv_e_batch_context_t *context =
        (iv_g_iv_e_batch_context_t *)opaque;

    uint8_t seed[32] = {0};

    uint8_t shared_secret[32] = {0};

    uint8_t t_sess[32] = {0};

    int result = -1;

    if (context == NULL) {
        return -1;
    }

    iv_g_iv_e_batch_cleanup(context);

    const bool data_operation =
        context->operation == IV_G_BATCH_DATA_ENCRYPTION ||
        context->operation == IV_G_BATCH_DATA_DECRYPTION;

    const bool ack_operation =
        context->operation == IV_G_BATCH_ACK_GENERATION ||
        context->operation == IV_G_BATCH_ACK_VERIFICATION;

    if (!data_operation && !ack_operation) {
        return -1;
    }

    if (data_operation &&
        context->payload_bytes != IV_G_BATCH_PAYLOAD_0 &&
        context->payload_bytes != IV_G_BATCH_PAYLOAD_1 &&
        context->payload_bytes != IV_G_BATCH_PAYLOAD_2 &&
        context->payload_bytes != IV_G_BATCH_PAYLOAD_3) {

        return -1;
    }

    if (ack_operation &&
        context->payload_bytes != IV_A_ACK_STATUS_SIZE) {

        return -1;
    }

    /*
     * Synthetic experimental inputs only.
     * No live session keys or persistent sequence
     * counters are accessed.
     */

    for (size_t i = 0U; i < 32U; ++i) {

        seed[i] = (uint8_t)(i + 1U);

        shared_secret[i] = (uint8_t)(0x40U + i);

        t_sess[i] = (uint8_t)(0xA0U + i);
    }

    if (iv_a_operational_state_initialize_initial(
            &context->state,
            seed,
            shared_secret,
            t_sess,
            CONFIG_DEVICE_ID,
            CONFIG_CENTER_ID,
            0.0f) != 0) {

        goto cleanup;
    }

    const size_t device_id_len =
        strlen(CONFIG_DEVICE_ID);

    if (device_id_len == 0U ||
        device_id_len >
            sizeof(context->packet_context.device_id)) {

        goto cleanup;
    }

    memcpy(
        context->packet_context.device_id,
        CONFIG_DEVICE_ID,
        device_id_len
    );

    context->packet_context.device_id_len =
        (uint8_t)device_id_len;

    memcpy(
        context->packet_context.t_sess,
        t_sess,
        sizeof(t_sess)
    );

    context->packet_context.epoch =
        context->state.epoch;

    context->packet_context.direction = 0U;

    for (size_t i = 0U;
         i < sizeof(context->plaintext);
         ++i) {

        context->plaintext[i] =
            (uint8_t)(i & 0xFFU);
    }

    /*
     * Each operation receives a distinct sequence
     * within the isolated experimental batch.
     */

    if (context->operation ==
            IV_G_BATCH_DATA_DECRYPTION) {

        context->prepared_packet_stride =
            IV_A_PACKET_HEADER_SIZE +
            context->payload_bytes +
            IV_A_AEAD_TAG_SIZE;

        if (context->prepared_packet_stride >
                SIZE_MAX / IV_G_BATCH_EXECUTIONS) {

            goto cleanup;
        }

        context->prepared_packets_capacity =
            context->prepared_packet_stride *
            IV_G_BATCH_EXECUTIONS;

        context->prepared_packets = calloc(
            1U,
            context->prepared_packets_capacity
        );

        if (context->prepared_packets == NULL) {

            goto cleanup;
        }

        for (uint32_t i = 0U;
             i < IV_G_BATCH_EXECUTIONS;
             ++i) {

            context->packet_context.sequence =
                (uint64_t)i + 1ULL;

            if (iv_a_secure_packet_encrypt(
                    context->state.epoch_keys.k_aead,
                    context->state.epoch_keys.k_enc_nonce,
                    iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
                    context->plaintext,
                    context->payload_bytes,
                    context->prepared_packets +
                        (size_t)i *
                        context->prepared_packet_stride,

                    context->prepared_packet_stride,
                    &context->prepared_packet_lengths[i]
                ) != 0) {

                goto cleanup;
            }

            if (context->prepared_packet_lengths[i] !=
                IV_A_PACKET_HEADER_SIZE +
                context->payload_bytes +
                IV_A_AEAD_TAG_SIZE) {

                goto cleanup;
            }
        }
    }

    if (context->operation ==
            IV_G_BATCH_ACK_VERIFICATION) {

        if (IV_A_ACK_MAX_SIZE >
                SIZE_MAX / IV_G_BATCH_EXECUTIONS) {

            goto cleanup;
        }

        context->prepared_acks_capacity =
            (size_t)IV_A_ACK_MAX_SIZE *
            IV_G_BATCH_EXECUTIONS;

        context->prepared_acks = calloc(
            1U,
            context->prepared_acks_capacity
        );

        if (context->prepared_acks == NULL) {

            goto cleanup;
        }

        for (uint32_t i = 0U;
             i < IV_G_BATCH_EXECUTIONS;
             ++i) {

            context->packet_context.sequence =
                (uint64_t)i + 1ULL;

            if (iv_a_ack_create(
                    context->state.epoch_keys.k_ack_aead,
                    context->state.epoch_keys.k_ack_nonce,
                    iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
                    IV_A_ACK_STATUS_OK,
                    context->prepared_acks +
                        (size_t)i * IV_A_ACK_MAX_SIZE,

                    IV_A_ACK_MAX_SIZE,
                    &context->prepared_ack_lengths[i]
                ) != 0) {

                goto cleanup;
            }

            if (context->prepared_ack_lengths[i] !=
                    IV_A_ACK_MAX_SIZE) {

                goto cleanup;
            }
        }
    }

    context->packet_context.sequence = 0ULL;

    context->initialized = true;

    result = 0;

cleanup:

    mbedtls_platform_zeroize(seed, sizeof(seed));

    mbedtls_platform_zeroize(
        shared_secret,
        sizeof(shared_secret)
    );

    mbedtls_platform_zeroize(
        t_sess,
        sizeof(t_sess)
    );

    if (result != 0) {

        iv_g_iv_e_batch_cleanup(context);
    }

    return result;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_E_BATCH)

static int iv_g_iv_e_batch_execute(
    void *opaque,
    uint32_t execution_index)
{
    iv_g_iv_e_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        !context->state.initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS ||
        execution_index != context->completed_executions) {

        return -1;
    }

    context->packet_context.sequence =
        (uint64_t)execution_index + 1ULL;

    size_t output_length = 0U;

    uint8_t ack_status = 0xFFU;

    int result = -1;

    iv_g_cycle_stamp_t stamp = {0};

    iv_g_cycle_result_t measurement;

    switch (context->operation) {

    /*
     * 1. Authenticated data encryption.
     */

    case IV_G_BATCH_DATA_ENCRYPTION:

        iv_g_cycle_begin(&stamp);

        result = iv_a_secure_packet_encrypt(
            context->state.epoch_keys.k_aead,
            context->state.epoch_keys.k_enc_nonce,
            iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
            context->plaintext,
            context->payload_bytes,
            context->packet,
            sizeof(context->packet),
            &output_length
        );

        measurement = iv_g_cycle_end(&stamp);

        if (result != 0 ||
            output_length !=
                IV_A_PACKET_HEADER_SIZE +
                context->payload_bytes +
                IV_A_AEAD_TAG_SIZE) {

            return -1;
        }

        break;

    /*
     * 2. Authenticated data decryption.
     */

    case IV_G_BATCH_DATA_DECRYPTION:

        if (context->prepared_packets == NULL ||
            context->prepared_packet_stride == 0U) {

            return -1;
        }

        iv_g_cycle_begin(&stamp);

        result = iv_a_secure_packet_decrypt(
            context->state.epoch_keys.k_aead,
            context->state.epoch_keys.k_enc_nonce,
            iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
            context->prepared_packets +
                (size_t)execution_index *
                context->prepared_packet_stride,
            context->prepared_packet_lengths[execution_index],
            context->decrypted,
            sizeof(context->decrypted),
            &output_length
        );

        measurement = iv_g_cycle_end(&stamp);

        if (result != 0 ||
            output_length != context->payload_bytes ||
            memcmp(
                context->plaintext,
                context->decrypted,
                context->payload_bytes
            ) != 0) {

            return -1;
        }

        break;

    /*
     * 3. Authenticated ACK generation.
     */

    case IV_G_BATCH_ACK_GENERATION:

        iv_g_cycle_begin(&stamp);

        result = iv_a_ack_create(
            context->state.epoch_keys.k_ack_aead,
            context->state.epoch_keys.k_ack_nonce,
            iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
            IV_A_ACK_STATUS_OK,
            context->ack,
            sizeof(context->ack),
            &output_length
        );

        measurement = iv_g_cycle_end(&stamp);

        if (result != 0 ||
            output_length != IV_A_ACK_MAX_SIZE) {

            return -1;
        }

        break;

    /*
     * 4. Authenticated ACK verification.
     */

    case IV_G_BATCH_ACK_VERIFICATION:

        if (context->prepared_acks == NULL) {

            return -1;
        }

        iv_g_cycle_begin(&stamp);

        result = iv_a_ack_verify(
            context->state.epoch_keys.k_ack_aead,
            context->state.epoch_keys.k_ack_nonce,
            iv_a_packet_context_bind_digest(
                &context->packet_context,
                context->state.state_digest),
            context->prepared_acks +
                (size_t)execution_index *
                IV_A_ACK_MAX_SIZE,
            context->prepared_ack_lengths[execution_index],
            &ack_status
        );

        measurement = iv_g_cycle_end(&stamp);

        if (result != 0 ||
            ack_status != IV_A_ACK_STATUS_OK) {

            return -1;
        }

        break;

    default:

        return -1;
    }

    /*
     * Reject invalid or nonpositive cycle observations
     * before converting to unsigned accumulation.
     */

    if (!iv_g_cycle_result_valid(&measurement) ||
        measurement.cycles <= 0) {

        return -1;
    }

    const uint64_t observed_cycles =
        (uint64_t)measurement.cycles;

    const uint64_t processed_bytes =
        (uint64_t)context->payload_bytes;

    if (UINT64_MAX - context->total_operation_cycles <
            observed_cycles ||

        UINT64_MAX - context->total_processed_payload_bytes <
            processed_bytes) {

        return -1;
    }

    context->total_operation_cycles +=
        observed_cycles;

    context->total_processed_payload_bytes +=
        processed_bytes;

    context->completed_executions++;

    return 0;
}


/*
 * Duration-matched idle baseline.
 *
 * No authenticated communication operation
 * is executed during this baseline.
 */

static int iv_g_iv_e_batch_baseline(
    void *opaque,
    uint32_t execution_index)
{
    const iv_g_iv_e_batch_context_t *context = opaque;

    if (context == NULL ||
        !context->initialized ||
        execution_index >= IV_G_BATCH_EXECUTIONS) {

        return -1;
    }

    return 0;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_E_BATCH)

static int iv_g_run_iv_e_batches(void)
{
    /*
     * Allocate the common experimental context
     * outside the protocol task stack.
     */

    iv_g_iv_e_batch_context_t *context =
        calloc(1U, sizeof(*context));

    if (context == NULL) {

        ESP_LOGE(
            TAG,
            "IV-E experimental context allocation failed"
        );

        return -1;
    }

    int campaign_status = -1;

    const iv_g_batch_callbacks_t callbacks = {

        .context = context,

        .prepare = iv_g_iv_e_batch_prepare,

        .execute = iv_g_iv_e_batch_execute,

        .baseline = iv_g_iv_e_batch_baseline,

        .cleanup = iv_g_iv_e_batch_cleanup
    };

    /*
     * Four encryption configurations,
     * four decryption configurations,
     * one ACK generation configuration,
     * and one ACK verification configuration.
     */

    const struct {

        iv_g_batch_operation_t operation;

        uint32_t payload_bytes;

    } configurations[] = {

        {
            IV_G_BATCH_DATA_ENCRYPTION,
            IV_G_BATCH_PAYLOAD_0
        },
        {
            IV_G_BATCH_DATA_ENCRYPTION,
            IV_G_BATCH_PAYLOAD_1
        },
        {
            IV_G_BATCH_DATA_ENCRYPTION,
            IV_G_BATCH_PAYLOAD_2
        },
        {
            IV_G_BATCH_DATA_ENCRYPTION,
            IV_G_BATCH_PAYLOAD_3
        },

        {
            IV_G_BATCH_DATA_DECRYPTION,
            IV_G_BATCH_PAYLOAD_0
        },
        {
            IV_G_BATCH_DATA_DECRYPTION,
            IV_G_BATCH_PAYLOAD_1
        },
        {
            IV_G_BATCH_DATA_DECRYPTION,
            IV_G_BATCH_PAYLOAD_2
        },
        {
            IV_G_BATCH_DATA_DECRYPTION,
            IV_G_BATCH_PAYLOAD_3
        },

        {
            IV_G_BATCH_ACK_GENERATION,
            IV_A_ACK_STATUS_SIZE
        },
        {
            IV_G_BATCH_ACK_VERIFICATION,
            IV_A_ACK_STATUS_SIZE
        }
    };

    const uint32_t configuration_count =
        (uint32_t)(
            sizeof(configurations) /
            sizeof(configurations[0])
        );

    iv_g_batch_snapshot_t initial_snapshot = {0};

    if (iv_g_batch_read_energy_snapshot(
            &initial_snapshot) != 0 ||

        !initial_snapshot.valid ||

        energy_run_id == 0ULL ||

        initial_snapshot.energy_run_id !=
            energy_run_id) {

        ESP_LOGE(
            TAG,
            "IV-E requires valid physical energy monitoring"
        );

        goto cleanup;
    }

    const uint64_t expected_executions =
        (uint64_t)configuration_count *
        IV_G_BATCH_REPETITIONS *
        IV_G_BATCH_EXECUTIONS;

    uint64_t completed_campaign_executions = 0ULL;

    for (uint32_t configuration = 0U;
         configuration < configuration_count;
         ++configuration) {

        context->operation =
            configurations[configuration].operation;

        context->payload_bytes =
            configurations[configuration].payload_bytes;

        const char *operation_name =
            iv_g_batch_operation_name(
                context->operation
            );

        const bool data_operation =

            context->operation ==
                IV_G_BATCH_DATA_ENCRYPTION ||

            context->operation ==
                IV_G_BATCH_DATA_DECRYPTION;

        const uint32_t protected_bytes =

            data_operation

                ? IV_A_PACKET_HEADER_SIZE +
                  context->payload_bytes +
                  IV_A_AEAD_TAG_SIZE

                : IV_A_ACK_MAX_SIZE;

        ESP_LOGI(
            TAG,
            "IV_G_IV_E_CAMPAIGN_START: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "configuration_index=%u, "
            "operation=%s, "
            "payload_bytes=%u, "
            "protected_bytes=%u, "
            "batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            (unsigned int)configuration,
            operation_name,
            (unsigned int)context->payload_bytes,
            (unsigned int)protected_bytes,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );

        for (uint32_t batch_index = 0U;
             batch_index < IV_G_BATCH_REPETITIONS;
             ++batch_index) {

            /*
             * Reset counters once per batch pair.
             *
             * Preparation and cleanup preserve
             * the active execution counters.
             */

            context->completed_executions = 0U;

            context->total_operation_cycles = 0ULL;

            context->total_processed_payload_bytes =
                0ULL;

            const uint64_t batch_attempt_id =

                (uint64_t)configuration *
                    IV_G_BATCH_REPETITIONS +

                (uint64_t)batch_index + 1ULL;

            const iv_g_batch_parameters_t parameters = {

                .operation = context->operation,

                .batch_index = batch_index,

                .requested_executions =
                    IV_G_BATCH_EXECUTIONS,

                .payload_bytes =
                    context->payload_bytes,

                .whitening_probability =
                    IV_G_BATCH_WHITENING_LOW,

                .recovery_depth = 0U,

                .nominal_window_us =
                    IV_G_BATCH_NOMINAL_WINDOW_US
            };

            iv_g_batch_result_t result = {0};

            /*
             * Reuse the existing INA219 accounting
             * task and paired measurement engine.
             */

            const int batch_status =
                iv_g_batch_execute_pair(
                    &parameters,
                    &callbacks,
                    iv_g_batch_read_energy_snapshot,
                    &result
                );

            const int telemetry_status =
                iv_g_batch_emit_result(
                    CONFIG_DEVICE_ID,
                    energy_run_id,
                    batch_attempt_id,
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                    IV_G_BATCH_NOMINAL_SAMPLE_MS,
                    &result
                );

            const uint64_t expected_payload_bytes =

                (uint64_t)context->payload_bytes *
                IV_G_BATCH_EXECUTIONS;

            const uint64_t processed_protected_bytes =

                (uint64_t)protected_bytes *
                context->completed_executions;

            const bool association_valid =

                batch_status == 0 &&

                telemetry_status == 0 &&

                result.valid &&

                result.normalization_valid &&

                result.baseline_comparable &&

                result.active.before.energy_run_id ==
                    energy_run_id &&

                result.active.after.energy_run_id ==
                    energy_run_id &&

                result.baseline.before.energy_run_id ==
                    energy_run_id &&

                result.baseline.after.energy_run_id ==
                    energy_run_id &&

                result.active.completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                context->completed_executions ==
                    IV_G_BATCH_EXECUTIONS &&

                context->total_operation_cycles > 0ULL &&

                context->total_processed_payload_bytes ==
                    expected_payload_bytes;

            /*
             * Emit operation-specific observations
             * only after both measurement windows.
             */

            ESP_LOGI(
                TAG,
                "IV_G_IV_E_BATCH_CYCLES: "
                "device_id=%s, "
                "energy_run_id=%" PRIu64 ", "
                "batch_attempt_id=%" PRIu64 ", "
                "batch_index=%u, "
                "configuration_index=%u, "
                "operation=%s, "
                "payload_bytes=%u, "
                "protected_bytes=%u, "
                "completed_executions=%u, "
                "total_cycles=%" PRIu64 ", "
                "total_processed_payload_bytes=%" PRIu64 ", "
                "total_processed_protected_bytes=%" PRIu64 ", "
                "configured_cpu_frequency_mhz=%u, "
                "association_valid=%u, "
                "nominal_protocol_compliant=%u, "
                "negative_net_energy=%u",
                CONFIG_DEVICE_ID,
                energy_run_id,
                batch_attempt_id,
                (unsigned int)batch_index,
                (unsigned int)configuration,
                operation_name,
                (unsigned int)context->payload_bytes,
                (unsigned int)protected_bytes,
                (unsigned int)context->completed_executions,
                context->total_operation_cycles,
                context->total_processed_payload_bytes,
                processed_protected_bytes,
                (unsigned int)
                    CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
                (unsigned int)association_valid,
                (unsigned int)
                    result.nominal_protocol_compliant,
                (unsigned int)
                    result.negative_net_energy
            );

            if (!association_valid) {

                ESP_LOGE(
                    TAG,
                    "IV-E batch failed: "
                    "configuration=%u, "
                    "batch_index=%u, "
                    "status=%s",
                    (unsigned int)configuration,
                    (unsigned int)batch_index,
                    iv_g_batch_status_name(
                        result.status
                    )
                );

                goto cleanup;
            }

            completed_campaign_executions +=
                context->completed_executions;
        }

        ESP_LOGI(
            TAG,
            "IV_G_IV_E_CAMPAIGN_COMPLETE: "
            "device_id=%s, "
            "energy_run_id=%" PRIu64 ", "
            "configuration_index=%u, "
            "operation=%s, "
            "payload_bytes=%u, "
            "protected_bytes=%u, "
            "completed_batches=%u, "
            "executions_per_batch=%u",
            CONFIG_DEVICE_ID,
            energy_run_id,
            (unsigned int)configuration,
            operation_name,
            (unsigned int)context->payload_bytes,
            (unsigned int)protected_bytes,
            (unsigned int)IV_G_BATCH_REPETITIONS,
            (unsigned int)IV_G_BATCH_EXECUTIONS
        );
    }

    if (completed_campaign_executions !=
            expected_executions) {

        goto cleanup;
    }

    campaign_status = 0;

cleanup:

    iv_g_iv_e_batch_cleanup(context);

    mbedtls_platform_zeroize(
        context,
        sizeof(*context)
    );

    free(context);

    return campaign_status;
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_E_BATCH)

static void iv_g_iv_e_experiment_task(void *arg)
{
    (void)arg;

    const int result = iv_g_run_iv_e_batches();

    ESP_LOGI(
        TAG,
        "IV_G_IV_E_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Do not activate operational communication
     * after completing the IV-E campaigns.
     */

    vTaskDelete(NULL);
}

#endif



#if defined(CONFIG_IV_G_MODE_IV_F_BATCH)

static void iv_g_iv_f_experiment_task(void *arg)
{
    (void)arg;

#if defined(CONFIG_IV_G_IV_F_COMPUTATION_ONLY)

    const int result =
        iv_g_run_iv_f_computation_only();

    ESP_LOGI(
        TAG,
        "IV_F_COMPUTATION_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "result=%d, "
        "physical_energy_measurement_enabled=0, "
        "physical_energy_measurement_valid=0, "
        "live_session_commitment=0",
        CONFIG_DEVICE_ID,
        result
    );

    vTaskDelete(NULL);
    return;

#else

    const int result = iv_g_run_iv_f_batches();

    ESP_LOGI(
        TAG,
        "IV_G_IV_F_CAMPAIGN_EXIT: "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "result=%d",
        CONFIG_DEVICE_ID,
        energy_run_id,
        result
    );

    /*
     * Isolated computational experiments must not
     * activate subsequent operational communication.
     */

    vTaskDelete(NULL);

#endif /* CONFIG_IV_G_IV_F_COMPUTATION_ONLY */
}

#endif



/*
 * Temporary INA219 reliability diagnostic.
 * Not an accepted cryptographic energy experiment.
 */
#define INA219_ISOLATED_DIAGNOSTIC_ENABLED 0

#if INA219_ISOLATED_DIAGNOSTIC_ENABLED

static void ina219_isolated_diagnostic_task(void *argument)
{
    (void)argument;

    const int64_t duration_us = 120000000LL;

    uint32_t attempts = 0;
    uint32_t successful = 0;
    uint32_t read_failures = 0;
    uint32_t timeout_failures = 0;
    uint32_t deadline_failures = 0;
    uint32_t gap_failures = 0;

    int64_t maximum_acquisition_us = 0;
    int64_t maximum_gap_us = 0;
    int64_t previous_sample_us = 0;
    int64_t total_acquisition_us = 0;

    TickType_t period_ticks =
        pdMS_TO_TICKS(ENERGY_SAMPLE_PERIOD_MS);

    if (period_ticks == 0) {
        period_ticks = 1;
    }

    TickType_t last_wake = xTaskGetTickCount();

    const int64_t start_us = esp_timer_get_time();

    ESP_LOGI(
        TAG,
        "INA219_DIAGNOSTIC_START: "
        "duration_s=120, sample_period_ms=10, "
        "i2c_hz=50000, crypto_enabled=0, "
        "network_enabled=0"
    );

    while (esp_timer_get_time() - start_us < duration_us) {

        iv_a_energy_sample_t sample = {0};

        const int64_t acquisition_start_us =
            esp_timer_get_time();

        esp_err_t err = iv_a_energy_monitor_read(
            &energy_monitor,
            &sample
        );

        const int64_t acquisition_end_us =
            esp_timer_get_time();

        const int64_t acquisition_us =
            acquisition_end_us - acquisition_start_us;

        attempts++;

        if (acquisition_us > maximum_acquisition_us) {
            maximum_acquisition_us = acquisition_us;
        }

        if (acquisition_us < 0 ||
            acquisition_us >= ENERGY_MAX_ACQUISITION_US) {
            deadline_failures++;
        }

        if (err != ESP_OK) {

            read_failures++;

            if (err == ESP_ERR_TIMEOUT) {
                timeout_failures++;
            }

            ESP_LOGE(
                TAG,
                "INA219_DIAGNOSTIC_FAILURE: "
                "attempt=%u, error=%s, "
                "acquisition_us=%lld",
                (unsigned int)attempts,
                esp_err_to_name(err),
                (long long)acquisition_us
            );

        } else if (
            acquisition_us >= 0 &&
            acquisition_us < ENERGY_MAX_ACQUISITION_US
        ) {

            successful++;
            total_acquisition_us += acquisition_us;

            if ((successful % 1000U) == 0U) {
                ESP_LOGI(
                    TAG,
                    "INA219_PHYSICAL_SAMPLE: "
                    "sample=%u, bus_voltage_mv=%lu, "
                    "shunt_voltage_uv=%ld, "
                    "current_ma=%.3f, power_mw=%.3f",
                    (unsigned int)successful,
                    (unsigned long)sample.bus_voltage_mv,
                    (long)sample.shunt_voltage_uv,
                    (double)sample.current_ma,
                    (double)sample.power_mw
                );
            }

            if (previous_sample_us != 0) {

                const int64_t gap_us =
                    acquisition_end_us -
                    previous_sample_us;

                if (gap_us > maximum_gap_us) {
                    maximum_gap_us = gap_us;
                }

                if (gap_us <= 0 ||
                    gap_us > ENERGY_MAX_SAMPLE_GAP_US) {
                    gap_failures++;
                }
            }

            previous_sample_us = acquisition_end_us;
        }

        /*
         * Avoid repeated catch-up acquisitions following
         * an excessively delayed I2C transaction.
         */
        if (acquisition_us >= ENERGY_MAX_ACQUISITION_US) {
            last_wake = xTaskGetTickCount();
        }

        vTaskDelayUntil(&last_wake, period_ticks);
    }

    const int64_t elapsed_us =
        esp_timer_get_time() - start_us;

    const double mean_acquisition_us =
        successful > 0
        ? (double)total_acquisition_us /
          (double)successful
        : 0.0;

    const bool passed =
        attempts > 0 &&
        successful == attempts &&
        read_failures == 0 &&
        deadline_failures == 0 &&
        gap_failures == 0;

    ESP_LOGI(
        TAG,
        "INA219_DIAGNOSTIC_RESULT: "
        "elapsed_us=%lld, attempts=%u, "
        "successful=%u, read_failures=%u, "
        "timeout_failures=%u, "
        "deadline_failures=%u, gap_failures=%u, "
        "mean_acquisition_us=%.3f, "
        "max_acquisition_us=%lld, "
        "max_gap_us=%lld, passed=%d",
        (long long)elapsed_us,
        (unsigned int)attempts,
        (unsigned int)successful,
        (unsigned int)read_failures,
        (unsigned int)timeout_failures,
        (unsigned int)deadline_failures,
        (unsigned int)gap_failures,
        mean_acquisition_us,
        (long long)maximum_acquisition_us,
        (long long)maximum_gap_us,
        (int)passed
    );

    iv_a_energy_monitor_deinit(&energy_monitor);

    ESP_LOGI(
        TAG,
        "INA219_DIAGNOSTIC_EXIT: result=%s",
        passed ? "PASS" : "FAIL"
    );

    vTaskDelete(NULL);
}

#endif

void app_main(void)
{

#if defined(CONFIG_IV_G_IV_F_COMPUTATION_ONLY)

#if !defined(CONFIG_IV_G_MODE_IV_F_BATCH)
#error "IV-F computation-only requires IV-F batch mode"
#endif

#if INA219_ISOLATED_DIAGNOSTIC_ENABLED
#error "IV-F computation-only conflicts with INA219 diagnostic mode"
#endif

    ESP_LOGI(
        TAG,
        "IV_F_COMPUTATION_STARTUP: "
        "device_id=%s, "
        "configured_cpu_frequency_mhz=%u, "
        "physical_energy_measurement_enabled=0, "
        "physical_energy_measurement_valid=0, "
        "network_enabled=0, "
        "persistent_protocol_initialization_enabled=0",
        CONFIG_DEVICE_ID,
        (unsigned int)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ
    );

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t computation_core = 0;
#else
    const BaseType_t computation_core = 1;
#endif

    const BaseType_t computation_task_result =
        xTaskCreatePinnedToCore(
            iv_g_iv_f_experiment_task,
            "iv_f_computation",
            8192,
            NULL,
            5,
            NULL,
            computation_core
        );

    if (computation_task_result != pdPASS) {

        ESP_LOGE(
            TAG,
            "IV_F_COMPUTATION_TASK_CREATION_FAILED"
        );

        abort();
    }

    return;

#endif /* CONFIG_IV_G_IV_F_COMPUTATION_ONLY */


#if INA219_ISOLATED_DIAGNOSTIC_ENABLED

    ESP_LOGI(
        TAG,
        "INA219 diagnostic-only firmware; "
        "experimental accounting and protocol disabled"
    );

    esp_err_t diagnostic_init_result =
        iv_a_energy_monitor_init(
            &energy_monitor,
            I2C_NUM_0,
            25, 26, 50000U,
            0.1f,
            2.0f
        );

    if (diagnostic_init_result != ESP_OK) {
        ESP_LOGE(
            TAG,
            "INA219_DIAGNOSTIC_INIT_FAILED: %s",
            esp_err_to_name(diagnostic_init_result)
        );
        return;
    }

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t diagnostic_core = 0;
#else
    const BaseType_t diagnostic_core = 1;
#endif

    if (xTaskCreatePinnedToCore(
            ina219_isolated_diagnostic_task,
            "ina219_diag",
            4096,
            NULL,
            6,
            NULL,
            diagnostic_core) != pdPASS) {

        iv_a_energy_monitor_deinit(&energy_monitor);

        ESP_LOGE(
            TAG,
            "INA219_DIAGNOSTIC_TASK_CREATION_FAILED"
        );
    }

    return;

#endif


    ESP_LOGI(TAG, "Starting device %s", CONFIG_DEVICE_ID);

    if (hex_to_bytes(CONFIG_DEVICE_KEY_HEX, device_key, sizeof(device_key)) != 0) {
        ESP_LOGE(TAG, "DEVICE_KEY_HEX must contain exactly 64 hex characters");
        abort();
    }

    /*
     * Initialize NVS and advance persistent counters before networking.
     * Do not erase NVS automatically: that could reset security counters.
     */
    esp_err_t nvs_err = nvs_flash_init();
    if (nvs_err != ESP_OK) {
        ESP_LOGE(TAG, "NVS initialization failed: %s",
                 esp_err_to_name(nvs_err));
        abort();
    }


#if IV_G_CONTROLLED_ENERGY_ENABLED

#if !defined(CONFIG_IV_G_MODE_OPERATIONAL)
#error "Controlled energy requires integrated operational mode"
#endif

    /*
     * Controlled-energy hardware execution.
     *
     * The controller receives explicitly configured residual
     * energy inputs rather than physical energy measurements.
     *
     * Do not reset, initialize, update or fabricate persistent
     * physical energy accounting in this execution mode.
     */

    ESP_LOGW(
        TAG,
        "IV_G_CONTROLLED_STARTUP: "
        "energy_input_source=controlled, "
        "physical_energy_measurement_enabled=0, "
        "physical_energy_measurement_valid=0"
    );

#else

    if (check_experiment_energy_reset_button() != 0) {
        ESP_LOGE(TAG, "Experiment energy reset-button handling failed");
        abort();
    }

    /*
     * Start physical energy accounting immediately after
     * the optional experiment-reset gesture and before
     * persistent protocol initialization or networking.
     */
    if (initialize_energy_monitor() != 0) {
        ESP_LOGE(
            TAG,
            "INA219 initialization failed; "
            "operational startup disabled"
        );

        report_energy_accounting_invalidation(
            "monitor_initialization_failure"
        );

        start_persistent_recovery_only();
        return;
    }

    /*
     * Establish a valid initial accounting snapshot before
     * handing exclusive ownership to the background task.
     *
     * Successful diagnostic acquisition alone does not
     * establish a complete experiment energy history.
     */
    if (energy_accounting_fault) {
        ESP_LOGE(
            TAG,
            "Invalid persistent energy history; "
            "restart and perform explicit experiment energy reset"
        );

        report_energy_accounting_invalidation(
            "invalid_persistent_history"
        );

        /*
         * Permit local persistent transaction reconciliation,
         * but prohibit network and operational protocol startup.
         */
        start_persistent_recovery_only();
        return;
    }

    if (update_energy_measurement() != 0) {
        energy_accounting_fault = true;

        publish_energy_snapshot(
            0.0f,
            0,
            false
        );

        ESP_LOGE(
            TAG,
            "Initial energy measurement failed; "
            "experiment startup stopped"
        );

        report_energy_accounting_invalidation(
            "initial_measurement_failure"
        );

        start_persistent_recovery_only();
        return;
    }

    iv_a_energy_snapshot_t initial_energy_snapshot = {0};

    if (energy_accounting_fault ||
        read_full_energy_snapshot(
            &initial_energy_snapshot
        ) != 0) {

        energy_accounting_fault = true;

        publish_energy_snapshot(
            0.0f,
            0,
            false
        );

        ESP_LOGE(
            TAG,
            "Initial energy accounting snapshot invalid; "
            "experiment startup stopped"
        );

        report_energy_accounting_invalidation(
            "initial_snapshot_failure"
        );

        start_persistent_recovery_only();
        return;
    }

    ESP_LOGI(
        TAG,
        "Initial physical energy accounting snapshot verified"
    );

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t energy_monitor_core = 0;
#else
    const BaseType_t energy_monitor_core = 1;
#endif

    if (xTaskCreatePinnedToCore(
            energy_monitor_task,
            "energy_monitor",
            4096,
            NULL,
            6,
            NULL,
            energy_monitor_core) != pdPASS) {
        ESP_LOGE(TAG, "Could not create energy monitoring task");

        energy_accounting_fault = true;
        publish_energy_snapshot(0.0f, 0, false);

        report_energy_accounting_invalidation(
            "monitor_task_creation_failure"
        );

        start_persistent_recovery_only();
        return;
    }

    ESP_LOGI(TAG,
             "Independent energy monitoring started: "
             "nominal period=%u ms",
             (unsigned int)ENERGY_SAMPLE_PERIOD_MS);


#endif /* IV_G_CONTROLLED_ENERGY_ENABLED */

    ESP_ERROR_CHECK(iv_a_initialize(&boot_counter));
    ESP_LOGI(TAG, "Persistent boot/session counter: %llu",
             (unsigned long long)boot_counter);


#if IV_G_CONTROLLED_ENERGY_ENABLED

    /*
     * Controlled execution identity is associated with the
     * existing persistent device boot counter.
     *
     * This identity is not a physical energy-run identifier.
     */

    ESP_LOGI(
        TAG,
        "IV_G_CONTROLLED_RUN_START: "
        "device_id=%s, "
        "controlled_run_id=%" PRIu64 ", "
#if defined(CONFIG_IV_G_CONTROLLED_DYNAMIC_ENERGY)
        "controlled_initial_energy_percent=%u, "
        "controlled_energy_mode=dynamic, "
        "controlled_energy_schedule=90:50:20, "
        "controlled_energy_stage_duration_s=300, "
        "controlled_energy_total_duration_s=900, "
#else
        "controlled_energy_percent=%u, "
#endif
        "energy_input_source=controlled, "
        "physical_energy_measurement_enabled=0, "
        "physical_energy_measurement_valid=0",
        CONFIG_DEVICE_ID,
        (uint64_t)boot_counter,
        (unsigned int)IV_G_INITIAL_ENERGY_PERCENT
    );

#endif


    /*
     * Persistent bootstrap and pending transaction validation
     * are performed by restore_iv_e_reboot_state().
     *
     * Do not reject an interrupted authenticated IV-A renewal
     * before the protocol recovery task can process it.
     *
     * No operational session is activated at startup.
     */
    iv_a_bootstrap_ready = false;
    iv_a_operational_state_ready = false;


#if defined(CONFIG_IV_G_MODE_IV_B_BATCH)

#if defined(CONFIG_FREERTOS_UNICORE) && CONFIG_FREERTOS_UNICORE
    const BaseType_t drbg_core = 0;
#else
    const BaseType_t drbg_core = 1;
#endif

    const BaseType_t drbg_task_result =
        xTaskCreatePinnedToCore(
            iv_g_drbg_experiment_task,
            "iv_b_experiment",
            8192,
            NULL,
            5,
            NULL,
            drbg_core
        );

    if (drbg_task_result != pdPASS) {
        ESP_LOGE(
            TAG,
            "Could not create IV-B experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-B DRBG calibration enabled; "
        "network and operational tasks disabled"
    );

    return;

#endif


#if defined(CONFIG_IV_G_MODE_IV_C_BATCH)

#if defined(CONFIG_FREERTOS_UNICORE) && CONFIG_FREERTOS_UNICORE
    const BaseType_t iv_c_core = 0;
#else
    const BaseType_t iv_c_core = 1;
#endif

    const BaseType_t iv_c_task_result =
        xTaskCreatePinnedToCore(
            iv_g_iv_c_experiment_task,
            "iv_c_experiment",
            8192,
            NULL,
            5,
            NULL,
            iv_c_core
        );

    if (iv_c_task_result != pdPASS) {
        ESP_LOGE(
            TAG,
            "Could not create IV-C experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-C auxiliary and AES calibration enabled; "
        "network and operational tasks disabled"
    );

    return;

#endif


#if defined(CONFIG_IV_G_MODE_IV_D_BATCH)

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t iv_d_core = 0;
#else
    const BaseType_t iv_d_core = 1;
#endif

    const BaseType_t iv_d_task_result =
        xTaskCreatePinnedToCore(
            iv_g_iv_d_experiment_task,
            "iv_d_experiment",
            8192,
            NULL,
            5,
            NULL,
            iv_d_core
        );

    if (iv_d_task_result != pdPASS) {

        ESP_LOGE(
            TAG,
            "Could not create IV-D experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-D KDF and complete key-update measurement enabled; "
        "network and operational tasks disabled"
    );

    return;

#endif


#if defined(CONFIG_IV_G_MODE_IV_E_BATCH)

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t iv_e_core = 0;
#else
    const BaseType_t iv_e_core = 1;
#endif

    const BaseType_t iv_e_task_result =
        xTaskCreatePinnedToCore(
            iv_g_iv_e_experiment_task,
            "iv_e_experiment",
            8192,
            NULL,
            5,
            NULL,
            iv_e_core
        );

    if (iv_e_task_result != pdPASS) {

        ESP_LOGE(
            TAG,
            "Could not create IV-E experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-E authenticated packet-processing "
        "measurement enabled; "
        "network and operational tasks disabled"
    );

    return;

#endif


#if defined(CONFIG_IV_G_MODE_IV_F_BATCH)

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t iv_f_core = 0;
#else
    const BaseType_t iv_f_core = 1;
#endif

    const BaseType_t iv_f_task_result =
        xTaskCreatePinnedToCore(
            iv_g_iv_f_experiment_task,
            "iv_f_experiment",
            8192,
            NULL,
            5,
            NULL,
            iv_f_core
        );

    if (iv_f_task_result != pdPASS) {

        ESP_LOGE(
            TAG,
            "Could not create IV-F experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-F recovery and partial-rekey "
        "computation measurement enabled; "
        "network and operational tasks disabled"
    );

    return;

#endif

#if !defined(CONFIG_IV_G_MODE_IV_A_BATCH)
    if (initialize_application_source() != 0) {
        ESP_LOGE(TAG, "Application source initialization failed");
        abort();
    }
#endif

    wifi_init_sta();
    /*
     * IV-G(c): Keep the protocol task on a fixed CPU core
     * so that hardware cycle-counter observations do not
     * span different processor counters.
     *
     * Preserve the existing stack size and task priority.
     * Interrupts and normal scheduling remain enabled.
     */
#if defined(CONFIG_FREERTOS_UNICORE) && CONFIG_FREERTOS_UNICORE
    const BaseType_t protocol_core = 0;
#else
    const BaseType_t protocol_core = 1;
#endif

    /*
     * Initialize the telemetry consumer before allowing
     * the protocol task to submit measurement records.
     */
    if (iv_g_key_telemetry_start() != 0) {

        ESP_LOGW(
            TAG,
            "Deferred telemetry consumer unavailable; "
            "cryptographic protocol remains enabled"
        );
    }


#if defined(CONFIG_IV_G_MODE_IV_A_BATCH)

    const BaseType_t experiment_task_result =
        xTaskCreatePinnedToCore(
            iv_g_live_session_experiment_task,
            "iv_a_experiment",
            8192,
            NULL,
            5,
            NULL,
            protocol_core
        );

    if (experiment_task_result != pdPASS) {
        ESP_LOGE(
            TAG,
            "Could not create IV-A experimental task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV-A experimental mode enabled; "
        "normal operational task disabled"
    );

    return;

#endif

    const BaseType_t protocol_task_result =
        xTaskCreatePinnedToCore(
            device_protocol_task,
            "device_protocol",
            16384,
            NULL,
            5,
            NULL,
            protocol_core
        );

    if (protocol_task_result != pdPASS) {
        ESP_LOGE(
            TAG,
            "Could not create device protocol task"
        );

        abort();
    }

    ESP_LOGI(
        TAG,
        "IV_G_PROTOCOL_TASK_CONFIGURATION: "
        "core=%d, stack_bytes=16384, priority=5, "
        "configured_cpu_frequency_mhz=%d, "
        "exclusive_cpu_cycles=0",
        (int)protocol_core,
        (int)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ
    );
}
