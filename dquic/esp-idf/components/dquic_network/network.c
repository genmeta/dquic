#include "network.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "bootloader_random.h"
#include "cJSON.h"
#include "driver/gpio.h"
#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "nvs.h"

ESP_EVENT_DEFINE_BASE(DQUIC_SETUP_EVENT);
enum { APPLY_CREDENTIALS, CLOSE_PORTAL, RESTART_SETUP };
enum { SETUP_IDLE, SETUP_CONNECTING, SETUP_FAILED, SETUP_CONNECTED };
enum { PORTAL_STATUS_BUFFER_SIZE = 128, PORTAL_CONTENT_TYPE_BUFFER_SIZE = 32, PORTAL_JSON_BUFFER_SIZE = 512 };
static esp_netif_t *station, *access_point;
static httpd_handle_t portal;
static esp_timer_handle_t close_timer, button_timer;
static void (*notify)(void);
static atomic_bool connected, ipv4_ready, provisioned, time_synced;
static atomic_uint setup_state, disconnect_reason;
static bool sntp_started, setup_required;
static char service_name[16], ap_password[17];

static esp_err_t save_setup_mode(bool required)
{
    nvs_handle_t storage;
    esp_err_t error = nvs_open("dquic", NVS_READWRITE, &storage);
    if (error != ESP_OK) return error;
    error = nvs_set_u8(storage, "setup_required", required);
    if (error == ESP_OK) error = nvs_commit(storage);
    nvs_close(storage);
    return error;
}

static void check_button(void *arg)
{
    static int64_t pressed_at;
    if (gpio_get_level(GPIO_NUM_9) == 0) {
        if (!pressed_at) pressed_at = esp_timer_get_time();
    } else if (pressed_at) {
        bool held = esp_timer_get_time() - pressed_at >= 3000000;
        pressed_at = 0;
        // Restart only after release: GPIO9 low at reset selects the ROM downloader.
        if (held) esp_event_post(DQUIC_SETUP_EVENT, RESTART_SETUP, NULL, 0, 0);
    }
}

static void time_changed(struct timeval *now)
{
    atomic_store(&time_synced, true);
    printf("NETWORK: time synchronized\n");
    notify();
}

static void close_portal(void *arg)
{
    // HTTP shutdown and Wi-Fi changes run on the event loop, outside the timer task.
    esp_event_post(DQUIC_SETUP_EVENT, CLOSE_PORTAL, NULL, 0, 0);
}

static void event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == DQUIC_SETUP_EVENT) {
        if (id == APPLY_CREDENTIALS) {
            esp_timer_stop(close_timer);
            atomic_store(&setup_state, SETUP_CONNECTING);
            atomic_store(&disconnect_reason, 0);
            esp_wifi_disconnect();
            atomic_store(&connected, false);
            atomic_store(&ipv4_ready, false);
            ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, data));
            ESP_ERROR_CHECK(esp_wifi_connect());
            printf("PROVISIONING: credentials saved; connecting (password hidden)\n");
        } else if (id == CLOSE_PORTAL && portal && atomic_load(&ipv4_ready)) {
            ESP_ERROR_CHECK(httpd_stop(portal));
            portal = NULL;
            ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
            esp_netif_destroy_default_wifi(access_point);
            access_point = NULL;
            atomic_store(&provisioned, true);
            ESP_ERROR_CHECK(save_setup_mode(false));
            printf("PROVISIONING: complete; SoftAP and HTTP server stopped\n");
        } else if (id == RESTART_SETUP) {
            ESP_ERROR_CHECK(save_setup_mode(true));
            printf("PROVISIONING: BOOT held; restarting into browser setup\n");
            esp_restart();
        }
    } else if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_START) {
            wifi_config_t saved;
            ESP_ERROR_CHECK(esp_wifi_get_config(WIFI_IF_STA, &saved));
            if (saved.sta.ssid[0] && !setup_required) {
                atomic_store(&setup_state, SETUP_CONNECTING);
                ESP_ERROR_CHECK(esp_wifi_connect());
                printf("PROVISIONING: saved credentials; connecting\n");
            }
        } else if (id == WIFI_EVENT_STA_CONNECTED) {
            atomic_store(&connected, true);
            esp_netif_create_ip6_linklocal(station);
            printf("NETWORK: Wi-Fi connected\n");
        } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
            wifi_event_sta_disconnected_t *failure = data;
            atomic_store(&connected, false);
            atomic_store(&ipv4_ready, false);
            esp_timer_stop(close_timer);
            if (failure->reason != WIFI_REASON_ASSOC_LEAVE) {
                atomic_store(&disconnect_reason, failure->reason);
                atomic_store(&setup_state, SETUP_FAILED);
                printf("NETWORK: Wi-Fi disconnected (reason=%u)\n", failure->reason);
                if (atomic_load(&provisioned)) esp_wifi_connect();
            }
        }
    } else if (base == IP_EVENT) {
        if (id == IP_EVENT_STA_GOT_IP || id == IP_EVENT_GOT_IP6) {
            // AP-side IP events must never become dquic business addresses.
            if (id == IP_EVENT_GOT_IP6 && ((ip_event_got_ip6_t *)data)->esp_netif != station) return;
            if (id == IP_EVENT_STA_GOT_IP) {
                ip_event_got_ip_t *got = data;
                atomic_store(&ipv4_ready, true);
                atomic_store(&setup_state, SETUP_CONNECTED);
                printf("NETWORK: IPv4 " IPSTR "\n", IP2STR(&got->ip_info.ip));
                if (!atomic_load(&provisioned)) {
                    esp_timer_stop(close_timer);
                    ESP_ERROR_CHECK(esp_timer_start_once(close_timer, 15000000));
                }
            }
            if (!sntp_started) {
                esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
                esp_sntp_setservername(0, "pool.ntp.org");
                esp_sntp_setservername(1, "time.cloudflare.com");
                esp_sntp_set_time_sync_notification_cb(time_changed);
                esp_sntp_init();
                sntp_started = true;
            }
        } else if (id == IP_EVENT_STA_LOST_IP) {
            atomic_store(&ipv4_ready, false);
            atomic_store(&setup_state, SETUP_CONNECTING);
            esp_timer_stop(close_timer);
        }
    }
    notify();
}

static esp_err_t page(httpd_req_t *req)
{
    extern const char start[] asm("_binary_index_html_start");
    extern const char end[] asm("_binary_index_html_end");
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, start, end - start - 1);
}

static esp_err_t status(httpd_req_t *req)
{
    const char *states[] = {"idle", "connecting", "failed", "connected"};
    esp_netif_ip_info_t info = {0};
    if (atomic_load(&ipv4_ready)) esp_netif_get_ip_info(station, &info);
    char response[PORTAL_STATUS_BUFFER_SIZE];
    snprintf(response, sizeof(response), "{\"state\":\"%s\",\"ip\":\"" IPSTR "\",\"reason\":%u}",
             states[atomic_load(&setup_state)], IP2STR(&info.ip), atomic_load(&disconnect_reason));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, response);
}

static esp_err_t configure(httpd_req_t *req)
{
    char type[PORTAL_CONTENT_TYPE_BUFFER_SIZE], body[PORTAL_JSON_BUFFER_SIZE];
    if (httpd_req_get_hdr_value_str(req, "Content-Type", type, sizeof(type)) != ESP_OK ||
        strcmp(type, "application/json") != 0 || req->content_len == 0 || req->content_len >= sizeof(body)) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Expected a JSON body under 512 bytes");
    }
    size_t received = 0;
    while (received < req->content_len) {
        int count = httpd_req_recv(req, body + received, req->content_len - received);
        if (count <= 0) {
            return httpd_resp_send_err(req, count == HTTPD_SOCK_ERR_TIMEOUT ? HTTPD_408_REQ_TIMEOUT : HTTPD_400_BAD_REQUEST,
                                       "Could not receive credentials");
        }
        received += count;
    }
    body[received] = 0;
    cJSON *json = cJSON_ParseWithOpts(body, NULL, true);
    cJSON *ssid = cJSON_GetObjectItemCaseSensitive(json, "ssid");
    cJSON *password = cJSON_GetObjectItemCaseSensitive(json, "password");
    bool valid = cJSON_IsString(ssid) && cJSON_IsString(password);
    size_t ssid_length = valid ? strlen(ssid->valuestring) : 0;
    size_t password_length = valid ? strlen(password->valuestring) : 0;
    valid = valid && ssid_length > 0 && ssid_length <= 32 &&
            (password_length == 0 || (password_length >= 8 && password_length <= 64));
    if (valid && password_length == 64) {
        valid = strspn(password->valuestring, "0123456789abcdefABCDEF") == 64;
    }
    if (!valid) {
        cJSON_Delete(json);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid SSID or Wi-Fi password length");
    }
    wifi_config_t wifi = {0};
    memcpy(wifi.sta.ssid, ssid->valuestring, ssid_length);
    memcpy(wifi.sta.password, password->valuestring, password_length);
    cJSON_Delete(json);
    esp_err_t error = esp_event_post(DQUIC_SETUP_EVENT, APPLY_CREDENTIALS, &wifi, sizeof(wifi), 0);
    memset(&wifi, 0, sizeof(wifi));
    memset(body, 0, sizeof(body));
    if (error != ESP_OK) return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Please retry");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, "{\"accepted\":true}");
}

static esp_err_t load_ap_password(void)
{
    nvs_handle_t storage;
    esp_err_t error = nvs_open("dquic", NVS_READWRITE, &storage);
    if (error != ESP_OK) return error;
    size_t length = sizeof(ap_password);
    error = nvs_get_str(storage, "ap_password", ap_password, &length);
    if (error == ESP_ERR_NVS_NOT_FOUND) {
        uint8_t random[8];
        bootloader_random_enable();
        esp_fill_random(random, sizeof(random));
        bootloader_random_disable();
        for (unsigned i = 0; i < sizeof(random); ++i) {
            snprintf(ap_password + 2 * i, 3, "%02x", random[i]);
        }
        error = nvs_set_str(storage, "ap_password", ap_password);
        if (error == ESP_OK) error = nvs_commit(storage);
    }
    if (error == ESP_OK) {
        uint8_t required = 1;
        error = nvs_get_u8(storage, "setup_required", &required);
        if (error == ESP_ERR_NVS_NOT_FOUND) {
            error = nvs_set_u8(storage, "setup_required", 1);
            if (error == ESP_OK) error = nvs_commit(storage);
        }
        setup_required = required != 0;
    }
    nvs_close(storage);
    return error;
}

int dquic_network_start(void (*changed)(void))
{
    notify = changed;
    esp_err_t error = nvs_flash_init();
    if (error == ESP_ERR_NVS_NO_FREE_PAGES || error == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        error = nvs_flash_init();
    }
    ESP_ERROR_CHECK(error);
    ESP_ERROR_CHECK(load_ap_password());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    station = esp_netif_create_default_wifi_sta();
    access_point = esp_netif_create_default_wifi_ap();
    if (!station || !access_point) return ESP_ERR_NO_MEM;
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(DQUIC_SETUP_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    const esp_timer_create_args_t timer = { .callback = close_portal, .name = "setup_done" };
    ESP_ERROR_CHECK(esp_timer_create(&timer, &close_timer));
    const gpio_config_t button = {
        .pin_bit_mask = 1ULL << GPIO_NUM_9,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&button));
    const esp_timer_create_args_t button_poll = { .callback = check_button, .name = "setup_button" };
    ESP_ERROR_CHECK(esp_timer_create(&button_poll, &button_timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(button_timer, 100000));
    wifi_init_config_t wifi = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wifi));
    uint8_t mac[6];
    ESP_ERROR_CHECK(esp_wifi_get_mac(WIFI_IF_STA, mac));
    snprintf(service_name, sizeof(service_name), "DQUIC_%02X%02X%02X", mac[3], mac[4], mac[5]);
    wifi_config_t ap = {0};
    memcpy(ap.ap.ssid, service_name, strlen(service_name));
    memcpy(ap.ap.password, ap_password, strlen(ap_password));
    ap.ap.ssid_len = strlen(service_name);
    ap.ap.channel = 1;
    ap.ap.authmode = WIFI_AUTH_WPA2_PSK;
    ap.ap.max_connection = 2;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    ESP_ERROR_CHECK(esp_wifi_start());
    httpd_config_t server = HTTPD_DEFAULT_CONFIG();
    server.max_open_sockets = 3;
    server.lru_purge_enable = true;
    ESP_ERROR_CHECK(httpd_start(&portal, &server));
    const httpd_uri_t routes[] = {
        { .uri = "/", .method = HTTP_GET, .handler = page },
        { .uri = "/status", .method = HTTP_GET, .handler = status },
        { .uri = "/configure", .method = HTTP_POST, .handler = configure },
    };
    for (unsigned i = 0; i < sizeof(routes) / sizeof(routes[0]); ++i) {
        ESP_ERROR_CHECK(httpd_register_uri_handler(portal, &routes[i]));
    }
    printf("PROVISIONING: SoftAP SSID=%s password=%s URL=http://192.168.4.1\n", service_name, ap_password);
    printf("READY: SoftAP browser provisioning\n");
    notify();
    return ESP_OK;
}

int dquic_network_snapshot(dquic_network_state *state)
{
    memset(state, 0, sizeof(*state));
    state->connected = atomic_load(&connected);
    state->provisioned = atomic_load(&provisioned);
    state->time_synced = atomic_load(&time_synced);
    if (!state->connected) return ESP_OK;
    state->ifindex = esp_netif_get_netif_impl_index(station);
    if (atomic_load(&ipv4_ready)) {
        esp_netif_ip_info_t info;
        esp_err_t error = esp_netif_get_ip_info(station, &info);
        if (error != ESP_OK) return error;
        memcpy(state->ipv4, &info.ip.addr, 4);
    }
    esp_ip6_addr_t addresses[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int count = esp_netif_get_all_ip6(station, addresses);
    for (int i = 0; i < count && state->ipv6_count < 6; ++i) {
        memcpy(state->ipv6[state->ipv6_count++], addresses[i].addr, 16);
    }
    return ESP_OK;
}
