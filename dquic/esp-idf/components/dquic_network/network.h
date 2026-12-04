#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool connected;
    bool provisioned;
    bool time_synced;
    uint8_t ipv4[4];
    uint8_t ipv6[6][16];
    unsigned ipv6_count;
    unsigned ifindex;
} dquic_network_state;

int dquic_network_start(void (*changed)(void));
int dquic_network_snapshot(dquic_network_state *state);
