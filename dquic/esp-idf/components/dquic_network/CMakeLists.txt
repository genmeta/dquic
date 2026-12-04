idf_component_register(SRCS "network.c" INCLUDE_DIRS "."
    REQUIRES nvs_flash esp_wifi esp_netif esp_event esp_http_server esp_timer esp_driver_gpio esp_system json lwip bootloader_support
    EMBED_TXTFILES "index.html")
