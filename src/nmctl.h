#pragma once
#include <gio/gio.h>
#include <NetworkManager.h>
#define NMCTL_BUS "org.nmctl.Daemon"
#define NMCTL_PATH "/org/nmctl/Daemon"
#define NMCTL_IFACE "org.nmctl.Daemon1"
#define NMCTL_ACTION "org.nmctl.manage-bypass"

typedef enum { CLIENT_ASSOCIATED, CLIENT_REACHABLE, CLIENT_UNCONFIRMED, CLIENT_FAILED } ClientState;
typedef enum { NAME_NONE, NAME_DHCP, NAME_MDNS } ClientNameSource;
typedef enum { DEVICE_UNKNOWN, DEVICE_APPLE, DEVICE_WINDOWS, DEVICE_ANDROID } DeviceKind;
typedef struct {
    char *iface, *mac, *name, *addresses;
    char *vendor, *identity_reason;
    ClientNameSource name_source;
    DeviceKind device_kind;
    gboolean mac_local;
    char *neighbor_addresses;
    ClientState state;
    gboolean wired, neighbor_valid, lease_valid;
    gint64 sampled_at,stats_generation;
    gint signal;
    gboolean has_signal, has_rx, has_tx;
    guint64 rx, tx;
    guint connected;
    double rx_mbps, tx_mbps;
} Client;

typedef struct {
    char *iface, *name;
    gboolean wired;
    GPtrArray *clients;
    char *error;
} SharedNetwork;

typedef struct {
    char *iface, *gateway4, *gateway6;
    char *direct_dns;
    /* Canonical connected prefixes, including hotspot subnets. */
    GPtrArray *routes4, *routes6;
} Uplink;

gboolean valid_iface(const char *s);
gboolean valid_mac(const char *s);
void client_free(Client *c);
void share_free(SharedNetwork *h);
void uplink_free(Uplink *u);
GPtrArray *stations_read(const char *iface, GError **error);
void clients_add_neighbors(const char *iface, GPtrArray *clients);
void clients_add_names(GPtrArray *clients);
GPtrArray *network_shares(NMClient *nm);
Uplink *network_uplink(NMClient *nm, const char *preferred, const char *vpn_iface, GError **error);
GVariant *network_uplink_settings(NMClient *nm,const char *preferred,const char *vpn_iface);
char *uplink_fingerprint(const Uplink *u);
char *network_prefix(const char *address, guint prefix);

gboolean network_device_is_shared(NMDevice *device);
gboolean network_is_shared_kind(NMDeviceType type, gboolean active, gboolean software, NM80211Mode mode, const char *method);
Client *client_find(GPtrArray *clients, const char *mac);
void client_add_address(Client *c, const char *address, gboolean neighbor);
GPtrArray *client_ipv4_neighbors(const Client *c);
gboolean valid_host_address(const char *address);
const char *client_state_label(const Client *c);
void wired_merge_neighbor(GPtrArray *clients, const char *iface, const char *mac, const char *address, guint state);
void clients_merge_leases(GPtrArray *clients, const char *iface, const char *text, guint64 now, gboolean discover);
void clients_read_leases(GPtrArray *clients, const char *iface, gboolean discover);
GPtrArray *wired_read(const char *iface, GError **error);
GVariant *client_to_variant(const Client *c);
Client *client_from_variant(GVariant *dict);
GVariant *shares_to_variant(GPtrArray *shares, gboolean wired_only);
void shares_apply_snapshot(GPtrArray *shares, GVariant *snapshot, gint64 at, gint64 now);

char *device_display_name(const char *discovered);
void clients_add_mdns(GPtrArray *clients);
char *mdns_name_from_reply(GVariant *reply,int index,const char *address);

const char *route_action_label(const char *mode,gboolean direct);

const char *device_kind_label(DeviceKind kind);
void clients_add_identity(GPtrArray *clients);
