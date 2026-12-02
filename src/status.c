#include "status.h"
#include <string.h>
const char *status_observed_mode(GVariant *route,gint64 now) {
    gint64 sampled=0,until=0; const char *mode="unknown";
    if (!route || !g_variant_lookup(route,"ObservationSampledAt","x",&sampled) ||
        !g_variant_lookup(route,"ObservationValidUntil","x",&until) || sampled<=0 || now<sampled ||
        now-sampled>=10*G_USEC_PER_SEC || now>=until) return "unknown";
    g_variant_lookup(route,"ObservedMode","&s",&mode);
    return mode;
}
const char *status_mode_label(const char *mode) {
    if (!g_strcmp0(mode,"vpn")) return "VPN · 已观察";
    if (!g_strcmp0(mode,"direct")) return "直连 · 已观察";
    if (!g_strcmp0(mode,"mixed")) return "混合出口";
    if (!g_strcmp0(mode,"pending")) return "通信未确认";
    if (!g_strcmp0(mode,"other")) return "其他出口";
    return "未验证";
}
gboolean status_exit_verified(GVariant *exit,gint64 now) {
    const char *state=""; gint64 at=0;
    return exit && g_variant_lookup(exit,"Status","&s",&state) && !strcmp(state,"verified") &&
        g_variant_lookup(exit,"At","x",&at) && at>0 && now>=at && now-at<20*G_USEC_PER_SEC;
}
gboolean status_device_exit_verified(GVariant *route,GVariant *exit4,GVariant *exit6,gint64 now) {
    if (strcmp(status_observed_mode(route,now),"vpn")) return FALSE;
    const char *v4="unknown",*v6="unknown";
    g_variant_lookup(route,"Observed4","&s",&v4); g_variant_lookup(route,"Observed6","&s",&v6);
    gboolean have4=!strcmp(v4,"vpn"),have6=!strcmp(v6,"vpn");
    return (have4 || have6) && (!have4 || status_exit_verified(exit4,now)) && (!have6 || status_exit_verified(exit6,now));
}
