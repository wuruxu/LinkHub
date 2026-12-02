#pragma once
#include "nmctl.h"
#define POLICY_TABLE "42420"
#define POLICY_PRIORITY "97"
#define POLICY_LEGACY_PRIORITY "100"
#define POLICY_MARK "0x6d6f6c65"
#define POLICY_MULLVAD_TABLE "1836018789"
#define POLICY_VPN_TABLE "42421"
#define POLICY_VPN_MARK "0x4e4d0000"
#define POLICY_MODE_VPN GINT_TO_POINTER(2)
#define POLICY_NFT "nmctl_bypass"
typedef gboolean (*PolicyRunner)(const char *const *argv,const char *input,char **output,GError **error,gpointer data);
typedef struct {
    PolicyRunner runner;
    gpointer runner_data;
    char *journal;
    gboolean owned,cleanup_pending;
    guint64 request_id; /* Nonzero only while handling a user request. */
    const char *vpn_iface, *vpn_dns, *direct_dns, *direct_server;
    gboolean vpn_up,require_wireguard;
    char *applied;
    GPtrArray *reset_sources; /* Borrowed IPv4 addresses for the current switch only. */
} Policy;
gboolean policy_run(const char *const *argv,const char *input,char **output,GError **error,gpointer data);
gboolean policy_run_timeout(const char *const *argv,const char *input,char **output,GError **error,guint seconds);
char *policy_nft_script(const Uplink *u,GHashTable *clients,gboolean replace,GError **error);
char *policy_route_script(const Uplink *u,int family);
gboolean policy_probe_vpn(Policy *p,GError **error);
gboolean policy_probe_interfaces(Policy *p,GVariant **choices,GError **error);
char *policy_mode_script(const Policy *p,const Uplink *u,GHashTable *clients,gboolean replace,GError **error);
gboolean policy_apply(Policy *p,const Uplink *u,GHashTable *clients,GError **error);
gboolean policy_cleanup(Policy *p,GError **error);
gboolean policy_recover(Policy *p,GError **error);
