#include "nmctl.h"
#include <net/if.h>
#include <netlink/route/neighbour.h>
#include <sys/socket.h>
#include <string.h>
#include <errno.h>

static gboolean usable_mac(const char *mac) {
    if (!valid_mac(mac) || !strcmp(mac,"00:00:00:00:00:00")) return FALSE;
    return !(g_ascii_strtoull(mac,NULL,16)&1); /* unicast, locally administered allowed */
}
void wired_merge_neighbor(GPtrArray *clients,const char *iface,const char *mac,const char *address,guint state) {
    if (!valid_iface(iface) || !usable_mac(mac) || !valid_host_address(address) || (state&NUD_INCOMPLETE)) return;
    Client *c=NULL;
    for (guint i=0;i<clients->len;i++) {
        Client *candidate=clients->pdata[i];
        if (!strcmp(candidate->iface,iface) && !g_ascii_strcasecmp(candidate->mac,mac)) { c=candidate; break; }
    }
    if (!c) {
        c=g_new0(Client,1); c->wired=TRUE; c->state=CLIENT_UNCONFIRMED;
        c->iface=g_strdup(iface); c->mac=g_ascii_strdown(mac,-1); g_ptr_array_add(clients,c);
    }
    gboolean valid=state&(NUD_REACHABLE|NUD_STALE|NUD_DELAY|NUD_PROBE|NUD_PERMANENT|NUD_NOARP);
    c->neighbor_valid |= valid;
    if (state&NUD_REACHABLE) c->state=CLIENT_REACHABLE;
    else if (c->state!=CLIENT_REACHABLE) {
        if (c->neighbor_valid) c->state=CLIENT_UNCONFIRMED;
        else if (state&NUD_FAILED) c->state=CLIENT_FAILED;
    }
    client_add_address(c,address,valid);
}
void clients_merge_leases(GPtrArray *clients,const char *iface,const char *text,guint64 now,gboolean discover) {
    g_auto(GStrv) lines=g_strsplit(text,"\n",-1);
    for (guint l=0;lines[l];l++) {
        g_auto(GStrv) raw=g_strsplit_set(lines[l]," \t\r",-1);
        const char *f[5]={0}; guint count=0;
        for (guint i=0;raw[i] && count<5;i++) if (*raw[i]) f[count++]=raw[i];
        if (count<4 || !usable_mac(f[1]) || !valid_host_address(f[2])) continue;
        char *end=NULL; guint64 expiry=g_ascii_strtoull(f[0],&end,10);
        if (!g_ascii_isdigit(*f[0]) || !end || *end || (expiry && expiry<=now)) continue;
        /* A fresh neighbor mapping wins over a stale lease for the same IP. */
        gboolean conflict=FALSE;
        for (guint i=0;i<clients->len;i++) {
            Client *other=clients->pdata[i];
            if (strcmp(other->iface,iface) || !g_ascii_strcasecmp(other->mac,f[1])) continue;
            g_auto(GStrv) addresses=g_strsplit(other->neighbor_addresses ?: "",", ",-1);
            for (guint j=0;addresses[j];j++) if (!strcmp(addresses[j],f[2])) conflict=TRUE;
        }
        if (conflict) continue;
        Client *c=NULL;
        for (guint i=0;i<clients->len;i++) {
            Client *candidate=clients->pdata[i];
            if (!strcmp(candidate->iface,iface) && !g_ascii_strcasecmp(candidate->mac,f[1])) { c=candidate; break; }
        }
        if (!c && discover) {
            c=g_new0(Client,1); c->wired=TRUE; c->state=CLIENT_UNCONFIRMED;
            c->iface=g_strdup(iface); c->mac=g_ascii_strdown(f[1],-1); g_ptr_array_add(clients,c);
        }
        if (!c) continue;
        c->lease_valid=TRUE; client_add_address(c,f[2],FALSE);
        if (strcmp(f[3],"*") && g_utf8_validate(f[3],-1,NULL)) { g_free(c->name); c->name=g_strdup(f[3]); c->name_source=NAME_DHCP; }
    }
}
void clients_read_leases(GPtrArray *clients,const char *iface,gboolean discover) {
    if (!valid_iface(iface)) return;
    g_autofree char *path=g_strdup_printf("/var/lib/NetworkManager/dnsmasq-%s.leases",iface);
    g_autofree char *contents=NULL;
    if (g_file_get_contents(path,&contents,NULL,NULL))
        clients_merge_leases(clients,iface,contents,g_get_real_time()/G_USEC_PER_SEC,discover);
}
GPtrArray *wired_read(const char *iface,GError **error) {
    struct nl_sock *sock=nl_socket_alloc(); struct nl_cache *cache=NULL;
    GPtrArray *clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    guint index=if_nametoindex(iface); int index_errno=errno; int rc=-NLE_INVAL;
    if (!valid_iface(iface) || !index || !sock) goto fail;
    if ((rc=nl_connect(sock,NETLINK_ROUTE))<0) goto fail;
    struct timeval timeout={.tv_sec=2};
    setsockopt(nl_socket_get_fd(sock),SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
    if ((rc=rtnl_neigh_alloc_cache(sock,&cache))<0) goto fail;
    for (struct nl_object *o=nl_cache_get_first(cache);o;o=nl_cache_get_next(o)) {
        struct rtnl_neigh *n=(struct rtnl_neigh*)o;
        int family=rtnl_neigh_get_family(n);
        if (rtnl_neigh_get_ifindex(n)!=(int)index || (family!=AF_INET && family!=AF_INET6)) continue;
        struct nl_addr *ll=rtnl_neigh_get_lladdr(n),*dst=rtnl_neigh_get_dst(n);
        if (!ll || !dst || nl_addr_get_len(ll)!=6) continue;
        char mac[64],ip[128]; nl_addr2str(ll,mac,sizeof mac); nl_addr2str(dst,ip,sizeof ip);
        wired_merge_neighbor(clients,iface,mac,ip,rtnl_neigh_get_state(n));
    }
    nl_cache_free(cache); nl_socket_free(sock);
    clients_read_leases(clients,iface,TRUE); return clients;
fail:
    g_set_error(error,G_IO_ERROR,G_IO_ERROR_FAILED,"无法读取有线邻居表 (%s)：%s",iface,!index && index_errno ? g_strerror(index_errno):nl_geterror(rc));
    if (cache) nl_cache_free(cache);
    if (sock) nl_socket_free(sock);
    g_ptr_array_unref(clients); return NULL;
}
