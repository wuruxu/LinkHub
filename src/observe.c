#define G_LOG_DOMAIN "nmctl-observe"
#include "observe.h"
#include "config.h"
#include <json-glib/json-glib.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <glib/gstdio.h>

#define LOG_GROUP 42422
#define FLOW_LIMIT 8192
typedef struct {
    char device[64], iface[32];
    int family;
    gint64 seen, entry_at, sent[3], received[3]; /* direct, VPN, other */
} Flow;
struct Observer {
    PolicyRunner runner; gpointer data;
    char *journal, *signature, *physical, *vpn, *exception, *failure, *rules_json;
    GHashTable *flows;
    GHashTable *aliases, *cutoffs;
    GMutex mutex;
    GThread *thread;
    gint stopping;
    int fd;
    guint32 seq;
    gboolean have_seq, ready;
    guint64 serial;
    gint64 gap_until;
};
static gboolean fail_errno(GError **error, const char *operation) {
    g_set_error(error,G_IO_ERROR,g_io_error_from_errno(errno),"%s: %s",operation,g_strerror(errno));
    return FALSE;
}
gboolean observed_public_address(const char *address) {
    g_autoptr(GInetAddress) ip=g_inet_address_new_from_string(address);
    if (!ip) return FALSE;
    const char *v4[]={"0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","192.0.0.0/24","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3",NULL};
    if (g_inet_address_get_family(ip)==G_SOCKET_FAMILY_IPV6) {
        g_autoptr(GInetAddressMask) global=g_inet_address_mask_new_from_string("2000::/3",NULL);
        g_autoptr(GInetAddressMask) documentation=g_inet_address_mask_new_from_string("2001:db8::/32",NULL);
        return g_inet_address_mask_matches(global,ip) && !g_inet_address_mask_matches(documentation,ip);
    }
    for (guint i=0;v4[i];i++) {
        g_autoptr(GInetAddressMask) mask=g_inet_address_mask_new_from_string(v4[i],NULL);
        if (g_inet_address_mask_matches(mask,ip)) return FALSE;
    }
    return TRUE;
}
Observer *observer_new(PolicyRunner runner,gpointer data,const char *journal) {
    Observer *o=g_new0(Observer,1); o->runner=runner; o->data=data; o->journal=g_strdup(journal); o->fd=-1;
    o->flows=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    o->aliases=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    o->cutoffs=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    g_mutex_init(&o->mutex); return o;
}
void observer_alias(Observer *o,const char *alias,const char *device) {
    g_mutex_lock(&o->mutex); g_hash_table_replace(o->aliases,g_strdup(alias),g_strdup(device)); g_mutex_unlock(&o->mutex);
}
void observer_forget_device(Observer *o,const char *device,gint64 now) {
    g_mutex_lock(&o->mutex);
    const gint64 *previous=g_hash_table_lookup(o->cutoffs,device);
    if (previous && *previous>=now) { g_mutex_unlock(&o->mutex); return; }
    gint64 *cutoff=g_new(gint64,1); *cutoff=now; g_hash_table_replace(o->cutoffs,g_strdup(device),cutoff);
    GHashTableIter it; gpointer value; g_hash_table_iter_init(&it,o->flows);
    while (g_hash_table_iter_next(&it,NULL,&value)) if (!strcmp(((Flow*)value)->device,device)) g_hash_table_iter_remove(&it);
    g_mutex_unlock(&o->mutex);
}
void observer_gap(Observer *o,gint64 now) {
    /* A missing event may hide a second egress. Do not keep a positive badge. */
    g_mutex_lock(&o->mutex); g_hash_table_remove_all(o->flows); o->gap_until=now+OBSERVE_TTL; g_mutex_unlock(&o->mutex);
}
void observer_record(Observer *o,const ObservedPacket *p,gint64 now) {
    if (!*p->flow || (p->family!=4 && p->family!=6)) return;
    g_mutex_lock(&o->mutex);
    Flow *f=g_hash_table_lookup(o->flows,p->flow);
    if (p->entry && !p->reply && *p->device) {
        const char *device=g_hash_table_lookup(o->aliases,p->device);
        if (!device && g_str_has_prefix(p->ingress,"nmc")) goto done;
        if (!device) device=p->device;
        const gint64 *cutoff=g_hash_table_lookup(o->cutoffs,device);
        if (cutoff && now<=*cutoff) goto done;
        if (f && (strcmp(f->device,device) || strcmp(f->iface,p->ingress))) {
            /* Ambiguous ownership (e.g. spoofed/reused tuple): discard evidence. */
            g_hash_table_remove_all(o->flows); o->gap_until=now+OBSERVE_TTL; goto done;
        }
        if (!f) {
            if (g_hash_table_size(o->flows)>=FLOW_LIMIT) {
                GHashTableIter it; gpointer value; g_hash_table_iter_init(&it,o->flows);
                while (g_hash_table_iter_next(&it,NULL,&value)) if (now-((Flow*)value)->seen>OBSERVE_TTL) g_hash_table_iter_remove(&it);
                if (g_hash_table_size(o->flows)>=FLOW_LIMIT) { g_hash_table_remove_all(o->flows); o->gap_until=now+OBSERVE_TTL; goto done; }
            }
            f=g_new0(Flow,1); g_strlcpy(f->device,device,sizeof f->device); g_strlcpy(f->iface,p->ingress,sizeof f->iface);
            f->family=p->family; g_hash_table_insert(o->flows,g_strdup(p->flow),f);
        }
        f->seen=now; f->entry_at=now;
    } else if (!p->entry && f && now>=f->entry_at && now-f->entry_at<=OBSERVE_TTL) {
        const char *iface=p->reply ? p->ingress:p->egress;
        if (strcmp(p->reply ? p->egress:p->ingress,f->iface)) goto done;
        guint mode=!g_strcmp0(iface,o->vpn) ? 1:(!g_strcmp0(iface,o->physical) ? 0:2);
        if (!p->reply) f->sent[mode]=f->entry_at;
        /* Replies only confirm an outbound path seen in this observation epoch. */
        else if (f->sent[mode]>0 && now-f->sent[mode]<=OBSERVE_TTL) f->received[mode]=f->sent[mode];
        f->seen=now;
    }
done:
    g_mutex_unlock(&o->mutex);
}
static gboolean fresh(gint64 at,gint64 now) { return at>0 && now>=at && now-at<=OBSERVE_TTL; }
GVariant *observer_snapshot(Observer *o,GPtrArray *clients,gint64 now) {
    GVariantBuilder list; g_variant_builder_init(&list,G_VARIANT_TYPE("aa{sv}"));
    g_mutex_lock(&o->mutex);
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i]; g_autofree char *key=g_strdup_printf("%s/%s",c->iface,c->mac);
        guint paths[2]={0}, confirmed[2]={0}; gint64 at=0,until=now+OBSERVE_TTL;
        gint64 latest_sent[2][3]={{0}},latest_confirmed[2][3]={{0}};
        GHashTableIter it; gpointer value; g_hash_table_iter_init(&it,o->flows);
        while (g_hash_table_iter_next(&it,NULL,&value)) {
            Flow *f=value; if (strcmp(f->device,key)) continue;
            for (guint j=0;j<3;j++) if (fresh(f->sent[j],now)) {
                guint family=f->family==6; paths[family]|=1u<<j;
                latest_sent[family][j]=MAX(latest_sent[family][j],f->sent[j]);
                if (fresh(f->received[j],now)) {
                    confirmed[family]|=1u<<j; gint64 proof=MIN(f->sent[j],f->received[j]);
                    at=MAX(at,proof); latest_confirmed[family][j]=MAX(latest_confirmed[family][j],proof);
                }
            }
        }
        for (guint family=0;family<2;family++) for (guint j=0;j<3;j++) if (paths[family] & (1u<<j))
            until=MIN(until,(latest_confirmed[family][j] ?: latest_sent[family][j])+OBSERVE_TTL);
        const char *modes[3]; guint combined=paths[0]|paths[1];
        for (guint j=0;j<3;j++) {
            guint path=j==2 ? combined:paths[j], good=j==2 ? confirmed[0]|confirmed[1]:confirmed[j];
            if (j==2 && ((paths[0] & ~confirmed[0]) || (paths[1] & ~confirmed[1]))) good=0;
            /* A second path counts as mixed even if that path has not replied. */
            modes[j]=!o->ready || now<o->gap_until ? "unknown" :
                ((path & (path-1)) ? "mixed" : (path==4 ? "other" :
                (path && (good & path)==path ? (path==2 ? "vpn":"direct") : (path ? "pending":"unknown"))));
        }
        const char *detail=!o->ready ? (o->failure ?: "真实流量监测未就绪") :
            (now<o->gap_until ? "监测丢包或容量不足，等待完整的新证据" :
            (!combined ? "等待设备公网流量；不使用配置或路由预判替代证据" : "最近 30 秒观察窗口；仅代表经过本机的连接，不含 53/853 端口、局域网及直连例外，不验证 DNS 泄漏"));
        GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&b,"{sv}","Key",g_variant_new_string(key));
        g_variant_builder_add(&b,"{sv}","ObservedMode",g_variant_new_string(modes[2]));
        g_variant_builder_add(&b,"{sv}","Observed4",g_variant_new_string(modes[0]));
        g_variant_builder_add(&b,"{sv}","Observed6",g_variant_new_string(modes[1]));
        g_variant_builder_add(&b,"{sv}","ObservedAt",g_variant_new_int64(at));
        g_variant_builder_add(&b,"{sv}","ObservationSampledAt",g_variant_new_int64(now));
        g_variant_builder_add(&b,"{sv}","ObservationValidUntil",g_variant_new_int64(until));
        g_variant_builder_add(&b,"{sv}","ObservationDetail",g_variant_new_string(detail));
        g_variant_builder_add(&b,"{sv}","ObservationSerial",g_variant_new_uint64(o->serial));
        g_variant_builder_add_value(&list,g_variant_builder_end(&b));
    }
    g_mutex_unlock(&o->mutex); return g_variant_ref_sink(g_variant_builder_end(&list));
}
guint64 observer_serial(Observer *o) { g_mutex_lock(&o->mutex); guint64 serial=o->serial; g_mutex_unlock(&o->mutex); return serial; }

/* Minimal strict NFLOG decoder: accept only kernel unicast metadata. */
static const void *attr_data(const struct nlattr *a) { return (const char*)a+NLA_HDRLEN; }
static int attr_size(const struct nlattr *a) { return a ? a->nla_len-NLA_HDRLEN:0; }
static gboolean attrs(const void *data,int len,const struct nlattr **out,int count) {
    while (len>0) {
        const struct nlattr *a=data;
        if (len<NLA_HDRLEN || a->nla_len<NLA_HDRLEN || a->nla_len>len) return FALSE;
        guint type=a->nla_type & NLA_TYPE_MASK;
        if (type<(guint)count) { if (out[type]) return FALSE; out[type]=a; }
        int step=NLA_ALIGN(a->nla_len); if (step>len) return FALSE;
        data=(const char*)data+step; len-=step;
    }
    return TRUE;
}
static guint32 u32(const struct nlattr *a) { guint32 x=0; if (attr_size(a)==4) memcpy(&x,attr_data(a),4); return ntohl(x); }
static void decode(Observer *o,const struct nlmsghdr *nlh) {
    gint64 now=g_get_monotonic_time();
    if (nlh->nlmsg_type==NLMSG_DONE) return;
    if (nlh->nlmsg_type!=((NFNL_SUBSYS_ULOG<<8)|NFULNL_MSG_PACKET) || nlh->nlmsg_len<NLMSG_LENGTH(sizeof(struct nfgenmsg))) { observer_gap(o,now); return; }
    const struct nfgenmsg *nf=NLMSG_DATA(nlh);
    if (ntohs(nf->res_id)!=LOG_GROUP) return;
    const struct nlattr *a[NFULA_MAX+1]={0};
    if (!attrs(nf+1,nlh->nlmsg_len-NLMSG_LENGTH(sizeof *nf),a,G_N_ELEMENTS(a)) || attr_size(a[NFULA_SEQ])!=4) { observer_gap(o,now); return; }
    guint32 seq=u32(a[NFULA_SEQ]);
    if ((o->have_seq && seq!=o->seq+1) || (!o->have_seq && seq!=0)) observer_gap(o,now);
    o->seq=seq; o->have_seq=TRUE;
    if (attr_size(a[NFULA_PREFIX])<=0) { observer_gap(o,now); return; }
    const char *prefix=attr_data(a[NFULA_PREFIX]);
    if (!memchr(prefix,0,attr_size(a[NFULA_PREFIX]))) { observer_gap(o,now); return; }
    char enter[48],leave[48]; g_snprintf(enter,sizeof enter,"nmctl:%" G_GUINT64_FORMAT ":in",o->serial); g_snprintf(leave,sizeof leave,"nmctl:%" G_GUINT64_FORMAT ":out",o->serial);
    if (strcmp(prefix,enter) && strcmp(prefix,leave)) return;
    if (!a[NFULA_CT] || attr_size(a[NFULA_CT_INFO])!=4) { observer_gap(o,now); return; }
    struct nf_conntrack *ct=nfct_new();
    if (!ct) { observer_gap(o,now); return; }
    if (nfct_payload_parse(attr_data(a[NFULA_CT]),attr_size(a[NFULA_CT]),nf->nfgen_family,ct)<0 ||
        !nfct_attr_is_set(ct,ATTR_ID) || !nfct_attr_is_set(ct,ATTR_ORIG_L4PROTO)) { observer_gap(o,now); goto done; }
    guint proto=nfct_get_attr_u8(ct,ATTR_ORIG_L4PROTO);
    /* TCP/UDP only: ICMP errors do not prove a successful application reply. */
    if (proto!=IPPROTO_TCP && proto!=IPPROTO_UDP) goto done;
    gboolean v6=nf->nfgen_family==AF_INET6;
    if (!v6 && nf->nfgen_family!=AF_INET) goto done;
    const void *src=nfct_get_attr(ct,v6 ? ATTR_ORIG_IPV6_SRC:ATTR_ORIG_IPV4_SRC);
    const void *dst=nfct_get_attr(ct,v6 ? ATTR_ORIG_IPV6_DST:ATTR_ORIG_IPV4_DST);
    if (!src || !dst || !nfct_attr_is_set(ct,ATTR_ORIG_PORT_SRC) || !nfct_attr_is_set(ct,ATTR_ORIG_PORT_DST)) { observer_gap(o,now); goto done; }
    char source[INET6_ADDRSTRLEN],target[INET6_ADDRSTRLEN];
    inet_ntop(nf->nfgen_family,src,source,sizeof source); inet_ntop(nf->nfgen_family,dst,target,sizeof target);
    guint sport=ntohs(nfct_get_attr_u16(ct,ATTR_ORIG_PORT_SRC)),dport=ntohs(nfct_get_attr_u16(ct,ATTR_ORIG_PORT_DST));
    if (!observed_public_address(target) || !g_strcmp0(target,o->exception) || dport==53 || dport==853) goto done;
    /* A local transparent proxy/DNAT cannot validate the requested public path. */
    if (nfct_get_attr_u32(ct,ATTR_STATUS) & IPS_DST_NAT) goto done;
    ObservedPacket p={.family=v6 ? 6:4,.reply=u32(a[NFULA_CT_INFO])>=IP_CT_IS_REPLY,.entry=!strcmp(prefix,enter)};
    if (p.reply && proto==IPPROTO_TCP && (!nfct_attr_is_set(ct,ATTR_TCP_STATE) || nfct_get_attr_u8(ct,ATTR_TCP_STATE)!=TCP_CONNTRACK_ESTABLISHED)) goto done;
    g_snprintf(p.flow,sizeof p.flow,"%u/%u/%s/%s/%u/%u/%u/%u",nfct_get_attr_u32(ct,ATTR_ID),nfct_get_attr_u16(ct,ATTR_ZONE),source,target,proto,sport,dport,nf->nfgen_family);
    if (!if_indextoname(u32(a[NFULA_IFINDEX_INDEV]),p.ingress) || !if_indextoname(u32(a[NFULA_IFINDEX_OUTDEV]),p.egress)) goto done;
    if (p.entry) {
        /* Kernel ingress time prevents queued old packets becoming fresh evidence
         * after suspension/backlog. Postrouting confirmations use this timestamp. */
        if (attr_size(a[NFULA_TIMESTAMP])!=16) { observer_gap(o,now); goto done; }
        guint64 stamp[2]; memcpy(stamp,attr_data(a[NFULA_TIMESTAMP]),sizeof stamp);
        guint64 sec=GUINT64_FROM_BE(stamp[0]),usec=GUINT64_FROM_BE(stamp[1]);
        if (usec>=G_USEC_PER_SEC || sec>(G_MAXINT64-usec)/G_USEC_PER_SEC) { observer_gap(o,now); goto done; }
        gint64 age=g_get_real_time()-(gint64)(sec*G_USEC_PER_SEC+usec);
        if (age<0 || age>OBSERVE_TTL) goto done;
        now-=age;
        if (attr_size(a[NFULA_HWADDR])<(int)sizeof(struct nfulnl_msg_packet_hw)) { observer_gap(o,now); goto done; }
        const struct nfulnl_msg_packet_hw *hw=attr_data(a[NFULA_HWADDR]);
        if (ntohs(hw->hw_addrlen)!=6) goto done;
        g_snprintf(p.device,sizeof p.device,"%s/%02x:%02x:%02x:%02x:%02x:%02x",p.ingress,hw->hw_addr[0],hw->hw_addr[1],hw->hw_addr[2],hw->hw_addr[3],hw->hw_addr[4],hw->hw_addr[5]);
    }
    observer_record(o,&p,now);
done:
    nfct_destroy(ct);
}
static gpointer receive_loop(gpointer data) {
    Observer *o=data; char buffer[65536] __attribute__((aligned(8)));
    while (!g_atomic_int_get(&o->stopping)) {
        struct pollfd pollfd={.fd=o->fd,.events=POLLIN};
        int ready=poll(&pollfd,1,200); if (ready==0 || (ready<0 && errno==EINTR)) continue;
        if (ready<0) { observer_gap(o,g_get_monotonic_time()); break; }
        struct sockaddr_nl sender={0}; struct iovec iov={buffer,sizeof buffer};
        struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof sender,.msg_iov=&iov,.msg_iovlen=1};
        ssize_t size=recvmsg(o->fd,&msg,MSG_DONTWAIT);
        if (size<0) { if (errno!=EAGAIN && errno!=EINTR) observer_gap(o,g_get_monotonic_time()); continue; }
        if (size==0) { observer_gap(o,g_get_monotonic_time()); break; }
        if (sender.nl_pid || (msg.msg_flags & MSG_TRUNC)) { observer_gap(o,g_get_monotonic_time()); continue; }
        int left=size;
        for (struct nlmsghdr *h=(void*)buffer; NLMSG_OK(h,left); h=NLMSG_NEXT(h,left)) decode(o,h);
        if (left) observer_gap(o,g_get_monotonic_time());
    }
    g_mutex_lock(&o->mutex); o->ready=FALSE; g_mutex_unlock(&o->mutex);
    return NULL;
}
static gboolean configure_socket(int fd,int type,const void *value,int length,GError **error) {
    char buffer[256]={0}; struct nlmsghdr *h=(void*)buffer;
    h->nlmsg_len=NLMSG_LENGTH(sizeof(struct nfgenmsg)); h->nlmsg_type=(NFNL_SUBSYS_ULOG<<8)|NFULNL_MSG_CONFIG;
    h->nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK; h->nlmsg_seq=1;
    struct nfgenmsg *nf=NLMSG_DATA(h); nf->nfgen_family=AF_UNSPEC; nf->res_id=htons(LOG_GROUP);
    struct nlattr *a=(void*)(buffer+NLMSG_ALIGN(h->nlmsg_len)); a->nla_type=type; a->nla_len=NLA_HDRLEN+length;
    memcpy((char*)a+NLA_HDRLEN,value,length); h->nlmsg_len=NLMSG_ALIGN(h->nlmsg_len)+NLA_ALIGN(a->nla_len);
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    if (sendto(fd,buffer,h->nlmsg_len,0,(void*)&kernel,sizeof kernel)<0) return fail_errno(error,"NFLOG 配置");
    struct pollfd p={.fd=fd,.events=POLLIN};
    if (poll(&p,1,1000)<=0) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_TIMED_OUT,"NFLOG 配置超时"); return FALSE; }
    int n=recv(fd,buffer,sizeof buffer,0);
    if (n<(int)NLMSG_LENGTH(sizeof(struct nlmsgerr)) || h->nlmsg_type!=NLMSG_ERROR) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"NFLOG ACK 无效"); return FALSE; }
    struct nlmsgerr *ack=NLMSG_DATA(h);
    if (ack->error) { errno=-ack->error; return fail_errno(error,"NFLOG 配置"); }
    return TRUE;
}
static void stop_reader(Observer *o) {
    if (o->thread) { g_atomic_int_set(&o->stopping,1); g_thread_join(o->thread); o->thread=NULL; }
    if (o->fd>=0) { close(o->fd); o->fd=-1; }
    g_mutex_lock(&o->mutex); o->ready=FALSE; o->have_seq=FALSE; g_mutex_unlock(&o->mutex);
}
void observer_unavailable(Observer *o,const char *reason) {
    stop_reader(o); g_mutex_lock(&o->mutex);
    g_hash_table_remove_all(o->flows);
    g_free(o->failure); o->failure=g_strdup(reason); o->serial++;
    g_mutex_unlock(&o->mutex);
}
static gboolean owned_table(Observer *o,gboolean *exists,GError **error) {
    const char *args[]={NFT_PATH,"-j","list","tables",NULL}; g_autofree char *text=NULL;
    if (!o->runner(args,NULL,&text,error,o->data)) return FALSE;
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,text,-1,error)) return FALSE;
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(root)) goto invalid;
    JsonNode *items=json_object_get_member(json_node_get_object(root),"nftables");
    if (!items || !JSON_NODE_HOLDS_ARRAY(items)) goto invalid;
    JsonArray *list=json_node_get_array(items); *exists=FALSE;
    for (guint i=0;i<json_array_get_length(list);i++) {
        JsonNode *entry=json_array_get_element(list,i); if (!JSON_NODE_HOLDS_OBJECT(entry)) continue;
        JsonNode *node=json_object_get_member(json_node_get_object(entry),"table"); if (!node || !JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *t=json_node_get_object(node);
        if (g_strcmp0(json_object_get_string_member_with_default(t,"family",""),"inet") ||
            g_strcmp0(json_object_get_string_member_with_default(t,"name",""),OBSERVE_TABLE)) continue;
        *exists=TRUE;
        if (g_strcmp0(json_object_get_string_member_with_default(t,"comment",""),"nmctl observe v1") || !g_file_test(o->journal,G_FILE_TEST_EXISTS)) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_EXISTS,"监测表所有权不匹配，保留现有表"); return FALSE;
        }
    }
    return TRUE;
invalid:
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"监测表 JSON 无效"); return FALSE;
}
gboolean observer_cleanup(Observer *o,GError **error) {
    stop_reader(o);
    if (!g_file_test(o->journal,G_FILE_TEST_EXISTS)) return TRUE;
    gboolean exists;
    if (!owned_table(o,&exists,error)) return FALSE;
    if (exists) { const char *args[]={NFT_PATH,"delete","table","inet",OBSERVE_TABLE,NULL}; if (!o->runner(args,NULL,NULL,error,o->data)) return FALSE; }
    if (g_unlink(o->journal)<0 && errno!=ENOENT) return fail_errno(error,"清理监测恢复文件");
    g_clear_pointer(&o->signature,g_free); return TRUE;
}
void observer_free(Observer *o) {
    if (!o) return;
    stop_reader(o); g_hash_table_unref(o->flows); g_hash_table_unref(o->aliases); g_hash_table_unref(o->cutoffs); g_mutex_clear(&o->mutex);
    g_free(o->journal); g_free(o->signature); g_free(o->physical); g_free(o->vpn); g_free(o->exception); g_free(o->failure); g_free(o->rules_json); g_free(o);
}
static gint string_compare(gconstpointer a,gconstpointer b) { return strcmp(*(char*const*)a,*(char*const*)b); }
gboolean observer_update(Observer *o,GPtrArray *clients,const char *physical,const char *vpn,const char *exception,guint64 epoch,const char *network,GError **error) {
    g_autoptr(GPtrArray) names=g_ptr_array_new_with_free_func(g_free);
    /* Stable prefix hook: adding a namespace must not restart the collector or
     * erase unrelated clients' proof. Only validated aliases attribute flows. */
    g_ptr_array_add(names,g_strdup("nmc*"));
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        if (!valid_iface(c->iface)) continue;
        gboolean found=FALSE; for (guint j=0;j<names->len;j++) if (!strcmp(c->iface,names->pdata[j])) found=TRUE;
        if (!found) g_ptr_array_add(names,g_strdup(c->iface));
    }
    g_ptr_array_sort(names,string_compare);
    GString *signature=g_string_new(network ?: "");
    g_string_append_printf(signature,"|%" G_GUINT64_FORMAT "|%s|%u|%s|%u|%s",epoch,physical ?: "",physical ? if_nametoindex(physical):0,vpn ?: "",vpn ? if_nametoindex(vpn):0,exception ?: "");
    for (guint i=0;i<names->len;i++) g_string_append_printf(signature,"|%s:%u",(char*)names->pdata[i],if_nametoindex(names->pdata[i]));
    g_mutex_lock(&o->mutex);
    gboolean same=o->ready && !g_strcmp0(signature->str,o->signature);
    g_mutex_unlock(&o->mutex);
    const char *inspect[]={NFT_PATH,"-j","list","table","inet",OBSERVE_TABLE,NULL};
    if (same) {
        g_autofree char *current=NULL;
        same=o->runner(inspect,NULL,&current,NULL,o->data) && current && !g_strcmp0(current,o->rules_json);
    }
    if (same) { g_string_free(signature,TRUE); return TRUE; }
    stop_reader(o); g_mutex_lock(&o->mutex);
    g_hash_table_remove_all(o->flows); o->gap_until=0; o->serial++;
    g_free(o->signature); o->signature=g_string_free(signature,FALSE);
    g_free(o->physical); o->physical=g_strdup(physical); g_free(o->vpn); o->vpn=g_strdup(vpn);
    g_free(o->exception); o->exception=g_strdup(exception); g_clear_pointer(&o->failure,g_free);
    g_mutex_unlock(&o->mutex);
    gboolean exists=FALSE;
    if (!owned_table(o,&exists,error)) goto failed;
    if (!names->len) { if (!observer_cleanup(o,error)) goto failed; return TRUE; }
    /* Stop old producers before ACK exchange: packet messages must not race ACKs. */
    if (exists) {
        const char *remove[]={NFT_PATH,"delete","table","inet",OBSERVE_TABLE,NULL};
        if (!o->runner(remove,NULL,NULL,error,o->data)) goto failed;
        exists=FALSE;
    }
    o->fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_NETFILTER);
    if (o->fd<0) { fail_errno(error,"创建 NFLOG socket"); goto failed; }
    int receive_buffer=4*1024*1024; setsockopt(o->fd,SOL_SOCKET,SO_RCVBUF,&receive_buffer,sizeof receive_buffer);
    struct sockaddr_nl local={.nl_family=AF_NETLINK};
    if (bind(o->fd,(void*)&local,sizeof local)<0) { fail_errno(error,"绑定 NFLOG socket"); goto failed; }
    struct nfulnl_msg_config_cmd cmd={.command=NFULNL_CFG_CMD_BIND};
    struct nfulnl_msg_config_mode mode={.copy_mode=NFULNL_COPY_META};
    guint16 flags=htons(NFULNL_CFG_F_SEQ|NFULNL_CFG_F_CONNTRACK); guint32 threshold=htonl(1);
    if (!configure_socket(o->fd,NFULA_CFG_CMD,&cmd,sizeof cmd,error) ||
        !configure_socket(o->fd,NFULA_CFG_MODE,&mode,sizeof mode,error) ||
        !configure_socket(o->fd,NFULA_CFG_FLAGS,&flags,sizeof flags,error) ||
        !configure_socket(o->fd,NFULA_CFG_QTHRESH,&threshold,sizeof threshold,error)) goto failed;
    GString *rules=g_string_new(NULL);
    if (exists) g_string_append(rules,"delete table inet " OBSERVE_TABLE "\n");
    g_string_append(rules,"create table inet " OBSERVE_TABLE " { comment \"nmctl observe v1\"; }\n"
        "add chain inet " OBSERVE_TABLE " entry { type filter hook forward priority -199; policy accept; }\n"
        "add chain inet " OBSERVE_TABLE " exit { type filter hook postrouting priority 300; policy accept; }\n");
    for (guint i=0;i<names->len;i++) {
        const char *iface=names->pdata[i];
        g_string_append_printf(rules,"add rule inet " OBSERVE_TABLE " entry iifname \"%s\" ct direction original meta l4proto { tcp, udp } log prefix \"nmctl:%" G_GUINT64_FORMAT ":in\" group %u queue-threshold 1\n",iface,o->serial,LOG_GROUP);
        g_string_append_printf(rules,"add rule inet " OBSERVE_TABLE " exit iifname \"%s\" ct direction original meta l4proto { tcp, udp } log prefix \"nmctl:%" G_GUINT64_FORMAT ":out\" group %u queue-threshold 1\n",iface,o->serial,LOG_GROUP);
        g_string_append_printf(rules,"add rule inet " OBSERVE_TABLE " exit oifname \"%s\" ct direction reply meta l4proto { tcp, udp } log prefix \"nmctl:%" G_GUINT64_FORMAT ":out\" group %u queue-threshold 1\n",iface,o->serial,LOG_GROUP);
    }
    const char *apply[]={NFT_PATH,"-f","-",NULL};
    gboolean ok=g_file_set_contents(o->journal,"nmctl observe v1\n",-1,error) && o->runner(apply,rules->str,NULL,error,o->data);
    g_string_free(rules,TRUE); if (!ok) goto failed;
    g_clear_pointer(&o->rules_json,g_free);
    if (!o->runner(inspect,NULL,&o->rules_json,error,o->data)) goto failed;
    if (!o->rules_json) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"监测规则读取为空"); goto failed; }
    g_mutex_lock(&o->mutex); o->ready=TRUE; g_mutex_unlock(&o->mutex); g_atomic_int_set(&o->stopping,0); o->thread=g_thread_new("nmctl-observe",receive_loop,o);
    g_message("phase=observer-ready serial=%" G_GUINT64_FORMAT " interfaces=%u",o->serial,names->len); return TRUE;
failed:
    stop_reader(o); g_mutex_lock(&o->mutex);
    g_free(o->failure); o->failure=g_strdup(error && *error ? (*error)->message:"无法启动真实流量监测");
    g_mutex_unlock(&o->mutex); return FALSE;
}
