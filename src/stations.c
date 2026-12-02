#include "nmctl.h"
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <netlink/route/neighbour.h>
#include <netlink/route/addr.h>
#include <sys/socket.h>
#include <string.h>

typedef struct { GPtrArray *clients; const char *iface; int status; } Dump;
static double bitrate(struct nlattr *a) {
    struct nlattr *tb[NL80211_RATE_INFO_MAX+1] = {0};
    if (!a || nla_parse_nested(tb, NL80211_RATE_INFO_MAX,a,NULL)<0) return 0;
    if (tb[NL80211_RATE_INFO_BITRATE32] && nla_len(tb[NL80211_RATE_INFO_BITRATE32])>=4)
        return nla_get_u32(tb[NL80211_RATE_INFO_BITRATE32])/10.0;
    if (tb[NL80211_RATE_INFO_BITRATE] && nla_len(tb[NL80211_RATE_INFO_BITRATE])>=2)
        return nla_get_u16(tb[NL80211_RATE_INFO_BITRATE])/10.0;
    return 0;
}
static int station_cb(struct nl_msg *msg, void *data) {
    Dump *d=data;
    struct nlattr *tb[NL80211_ATTR_MAX+1]={0}, *st[NL80211_STA_INFO_MAX+1]={0};
    struct genlmsghdr *gh=nlmsg_data(nlmsg_hdr(msg));
    if (nla_parse(tb,NL80211_ATTR_MAX,genlmsg_attrdata(gh,0),genlmsg_attrlen(gh,0),NULL)<0 ||
        !tb[NL80211_ATTR_MAC] || nla_len(tb[NL80211_ATTR_MAC])!=6 || !tb[NL80211_ATTR_STA_INFO]) return NL_SKIP;
    if (nla_parse_nested(st,NL80211_STA_INFO_MAX,tb[NL80211_ATTR_STA_INFO],NULL)<0) return NL_SKIP;
    if (st[NL80211_STA_INFO_STA_FLAGS] && nla_len(st[NL80211_STA_INFO_STA_FLAGS]) >= (int)sizeof(struct nl80211_sta_flag_update)) {
        struct nl80211_sta_flag_update flags;
        memcpy(&flags,nla_data(st[NL80211_STA_INFO_STA_FLAGS]),sizeof flags);
        if ((flags.mask & (1u<<NL80211_STA_FLAG_ASSOCIATED)) && !(flags.set & (1u<<NL80211_STA_FLAG_ASSOCIATED))) return NL_SKIP;
    }
    const guint8 *m=nla_data(tb[NL80211_ATTR_MAC]);
    Client *c=g_new0(Client,1); c->iface=g_strdup(d->iface);
    c->mac=g_strdup_printf("%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);
    if (st[NL80211_STA_INFO_SIGNAL] && nla_len(st[NL80211_STA_INFO_SIGNAL])>=1) {
        c->has_signal=TRUE; c->signal=(gint8)nla_get_u8(st[NL80211_STA_INFO_SIGNAL]);
    }
#define COUNTER(field, upper) \
    if (st[NL80211_STA_INFO_##upper##_BYTES64] && nla_len(st[NL80211_STA_INFO_##upper##_BYTES64])>=8) { \
        c->field=nla_get_u64(st[NL80211_STA_INFO_##upper##_BYTES64]); c->has_##field=TRUE; \
    } else if (st[NL80211_STA_INFO_##upper##_BYTES] && nla_len(st[NL80211_STA_INFO_##upper##_BYTES])>=4) { \
        c->field=nla_get_u32(st[NL80211_STA_INFO_##upper##_BYTES]); c->has_##field=TRUE; }
    COUNTER(rx,RX); COUNTER(tx,TX);
#undef COUNTER
    if (st[NL80211_STA_INFO_CONNECTED_TIME] && nla_len(st[NL80211_STA_INFO_CONNECTED_TIME])>=4)
        c->connected=nla_get_u32(st[NL80211_STA_INFO_CONNECTED_TIME]);
    c->rx_mbps=bitrate(st[NL80211_STA_INFO_RX_BITRATE]);
    c->tx_mbps=bitrate(st[NL80211_STA_INFO_TX_BITRATE]);
    g_ptr_array_add(d->clients,c); return NL_OK;
}
static int finish_cb(struct nl_msg *msg,void *data) {
    Dump *d=data;
    d->status=(nlmsg_hdr(msg)->nlmsg_flags & NLM_F_DUMP_INTR) ? -NLE_DUMP_INTR : 0;
    return NL_STOP;
}
static int error_cb(struct sockaddr_nl *addr,struct nlmsgerr *err,void *data) {
    (void)addr; ((Dump*)data)->status=err->error; return NL_STOP;
}
GPtrArray *stations_read(const char *iface,GError **error) {
    struct nl_sock *sock=nl_socket_alloc(); struct nl_msg *msg=NULL;
    Dump d={g_ptr_array_new_with_free_func((GDestroyNotify)client_free),iface,1};
    const char *why="无法连接 nl80211"; int rc;
    if (!sock || (rc=genl_connect(sock))<0) goto fail;
    struct timeval timeout={.tv_sec=2};
    setsockopt(nl_socket_get_fd(sock),SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
    int family=genl_ctrl_resolve(sock,"nl80211");
    unsigned index=if_nametoindex(iface);
    if (family<0 || !index) { why="找不到无线接口或 nl80211"; goto fail; }
    msg=nlmsg_alloc();
    if (!msg || !genlmsg_put(msg,NL_AUTO_PORT,NL_AUTO_SEQ,family,0,NLM_F_DUMP,NL80211_CMD_GET_STATION,0) ||
        nla_put_u32(msg,NL80211_ATTR_IFINDEX,index)<0) goto fail;
    nl_socket_modify_cb(sock,NL_CB_VALID,NL_CB_CUSTOM,station_cb,&d);
    nl_socket_modify_cb(sock,NL_CB_FINISH,NL_CB_CUSTOM,finish_cb,&d);
    nl_socket_modify_err_cb(sock,NL_CB_CUSTOM,error_cb,&d);
    if (nl_send_auto(sock,msg)<0) goto fail;
    while (d.status>0) {
        rc=nl_recvmsgs_default(sock);
        if (rc<0) { why=nl_geterror(rc); goto fail; }
    }
    if (d.status<0) { why="无线设备拒绝查询或查询被中断"; goto fail; }
    gint64 sampled=g_get_monotonic_time();
    for (guint i=0;i<d.clients->len;i++) ((Client*)d.clients->pdata[i])->sampled_at=sampled;
    nlmsg_free(msg); nl_socket_free(sock); return d.clients;
fail:
    g_set_error(error,G_IO_ERROR,G_IO_ERROR_FAILED,"%s (%s)",why,iface);
    if (msg) nlmsg_free(msg);
    if (sock) nl_socket_free(sock);
    g_ptr_array_unref(d.clients); return NULL;
}
void clients_add_neighbors(const char *iface,GPtrArray *clients) {
    struct nl_sock *s=nl_socket_alloc(); struct nl_cache *cache=NULL;
    if (!s) return;
    if (nl_connect(s,NETLINK_ROUTE)<0) goto done;
    struct timeval timeout={.tv_sec=2};
    setsockopt(nl_socket_get_fd(s),SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
    if (rtnl_neigh_alloc_cache(s,&cache)<0) goto done;
    for (struct nl_object *o=nl_cache_get_first(cache);o;o=nl_cache_get_next(o)) {
        struct rtnl_neigh *n=(struct rtnl_neigh*)o;
        if (rtnl_neigh_get_ifindex(n)!=(int)if_nametoindex(iface) ||
            !(rtnl_neigh_get_state(n)&(NUD_REACHABLE|NUD_STALE|NUD_DELAY|NUD_PROBE|NUD_PERMANENT|NUD_NOARP)) ||
            (rtnl_neigh_get_state(n)&(NUD_FAILED|NUD_INCOMPLETE))) continue;
        struct nl_addr *ll=rtnl_neigh_get_lladdr(n), *dst=rtnl_neigh_get_dst(n);
        if (!ll || !dst) continue;
        char mac[64],ip[128]; nl_addr2str(ll,mac,sizeof mac); nl_addr2str(dst,ip,sizeof ip);
        for (guint i=0;i<clients->len;i++) {
            Client *c=clients->pdata[i];
            if (g_ascii_strcasecmp(c->mac,mac)) continue;
            client_add_address(c,ip,TRUE);
            c->neighbor_valid=TRUE;
        }
    }
done:
    if (cache) nl_cache_free(cache);
    nl_socket_free(s);
}
void clients_add_names(GPtrArray *clients) {
    GHashTable *interfaces=g_hash_table_new(g_str_hash,g_str_equal);
    for (guint i=0;i<clients->len;i++) g_hash_table_add(interfaces,((Client*)clients->pdata[i])->iface);
    GHashTableIter it; gpointer iface; g_hash_table_iter_init(&it,interfaces);
    while (g_hash_table_iter_next(&it,&iface,NULL)) clients_read_leases(clients,iface,FALSE);
    g_hash_table_unref(interfaces);
}
