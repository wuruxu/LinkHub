#define G_LOG_DOMAIN "nmctl-exit"
#include "exitprobe.h"
#include "observe.h"
#include <curl/curl.h>
#include <json-glib/json-glib.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <resolv.h>
#include <net/if.h>
#include <sys/socket.h>
#include <string.h>
#include <errno.h>

#define MAX_RESPONSE 16384
static const char *check_host(int family) { return family==6 ? "ipv6.am.i.mullvad.net":"ipv4.am.i.mullvad.net"; }
void exit_probe_clear(ExitProbe *p) { g_free(p->ip); g_free(p->detail); memset(p,0,sizeof *p); }
static gboolean invalid(GError **error,const char *text) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,text); return FALSE; }
gboolean exit_probe_parse(ExitProbe *p,const char *json,int family,GError **error) {
    p->ok=FALSE; g_clear_pointer(&p->ip,g_free);
    if (!json || strlen(json)>MAX_RESPONSE) return invalid(error,"出口响应过大或为空");
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,json,-1,error)) return FALSE;
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(root)) return invalid(error,"出口响应不是 JSON 对象");
    JsonObject *obj=json_node_get_object(root);
    JsonNode *ip=json_object_get_member(obj,"ip"),*mullvad=json_object_get_member(obj,"mullvad_exit_ip");
    if (!ip || !JSON_NODE_HOLDS_VALUE(ip) || json_node_get_value_type(ip)!=G_TYPE_STRING ||
        !mullvad || !JSON_NODE_HOLDS_VALUE(mullvad) || json_node_get_value_type(mullvad)!=G_TYPE_BOOLEAN)
        return invalid(error,"出口响应字段缺失或类型错误");
    const char *text=json_node_get_string(ip); g_autoptr(GInetAddress) address=g_inet_address_new_from_string(text);
    if (!address || !observed_public_address(text) || (g_inet_address_get_family(address)==G_SOCKET_FAMILY_IPV6 ? 6:4)!=family)
        return invalid(error,"出口 IP 无效或地址族不匹配");
    p->ip=g_strdup(text);
    if (!json_node_get_boolean(mullvad)) return invalid(error,"检测服务未将该出口识别为 Mullvad");
    p->ok=TRUE; return TRUE;
}
char *exit_probe_dns_answer(const guint8 *data,gsize length,guint16 id,int family,GError **error) {
    ns_msg message; ns_rr question;
    if (length>65535 || ns_initparse(data,length,&message)<0 || ns_msg_id(message)!=id ||
        !ns_msg_getflag(message,ns_f_qr) || ns_msg_getflag(message,ns_f_tc) || ns_msg_getflag(message,ns_f_opcode)!=ns_o_query || ns_msg_getflag(message,ns_f_rcode)!=ns_r_noerror ||
        ns_msg_count(message,ns_s_qd)!=1 || ns_parserr(&message,ns_s_qd,0,&question)<0 ||
        g_ascii_strcasecmp(ns_rr_name(question),check_host(family)) || ns_rr_class(question)!=ns_c_in ||
        ns_rr_type(question)!=(family==6 ? ns_t_aaaa:ns_t_a)) goto bad;
    for (int i=0;i<ns_msg_count(message,ns_s_an);i++) {
        ns_rr rr;
        if (ns_parserr(&message,ns_s_an,i,&rr)<0) goto bad;
        if (ns_rr_class(rr)!=ns_c_in || ns_rr_type(rr)!=(family==6 ? ns_t_aaaa:ns_t_a) || ns_rr_rdlen(rr)!=(family==6 ? 16:4)) continue;
        char text[INET6_ADDRSTRLEN];
        if (inet_ntop(family==6 ? AF_INET6:AF_INET,ns_rr_rdata(rr),text,sizeof text) && observed_public_address(text)) return g_strdup(text);
    }
bad:
    invalid(error,"VPN DNS 响应无效或没有所需地址；未回退系统 DNS"); return NULL;
}
/* Bounded TCP DNS over the same tunnel. No system resolver, proxy or fallback. */
static char *resolve_vpn(const char *iface,const char *dns,int family,GError **error) {
    guint8 query[512]; int size=res_mkquery(ns_o_query,check_host(family),ns_c_in,family==6 ? ns_t_aaaa:ns_t_a,NULL,0,NULL,query,sizeof query);
    if (size<12) { invalid(error,"无法构建 DNS 查询"); return NULL; }
    guint16 id=(guint16)g_random_int(); query[0]=id>>8; query[1]=id;
    g_autoptr(GInetAddress) address=g_inet_address_new_from_string(dns);
    if (!address) { invalid(error,"VPN DNS 地址无效"); return NULL; }
    g_autoptr(GSocket) socket=g_socket_new(g_inet_address_get_family(address),G_SOCKET_TYPE_STREAM,G_SOCKET_PROTOCOL_TCP,error);
    if (!socket) return NULL;
    if (setsockopt(g_socket_get_fd(socket),SOL_SOCKET,SO_BINDTODEVICE,iface,strlen(iface)+1)<0) {
        g_set_error(error,G_IO_ERROR,g_io_error_from_errno(errno),"无法将 DNS 绑定 VPN：%s",g_strerror(errno)); return NULL;
    }
    g_socket_set_timeout(socket,2);
    g_autoptr(GSocketAddress) dest=g_inet_socket_address_new(address,53);
    if (!g_socket_connect(socket,dest,NULL,error)) return NULL;
    guint8 request[514]; request[0]=size>>8; request[1]=size; memcpy(request+2,query,size);
    gsize sent=0;
    while (sent<(gsize)size+2) {
        gssize n=g_socket_send(socket,(char*)request+sent,size+2-sent,NULL,error);
        if (n<=0) return NULL;
        sent+=n;
    }
    guint8 reply[65537]; gsize received=0,needed=2; gint64 deadline=g_get_monotonic_time()+2*G_USEC_PER_SEC;
    while (received<needed && g_get_monotonic_time()<deadline) {
        gssize n=g_socket_receive(socket,(char*)reply+received,needed-received,NULL,error);
        if (n<=0) { if (n==0) invalid(error,"VPN DNS 提前关闭连接"); return NULL; }
        received+=n;
        if (received==2) { needed=2+((guint)reply[0]<<8)+reply[1]; if (needed<14) { invalid(error,"VPN DNS 响应过短"); return NULL; } }
    }
    if (received!=needed) { invalid(error,"VPN DNS 读取超时"); return NULL; }
    return exit_probe_dns_answer(reply+2,received-2,id,family,error);
}
gboolean exit_probe_check_dns(const char *iface,const char *dns,GError **error) {
    g_autofree char *answer=resolve_vpn(iface,dns,4,error);
    return answer!=NULL;
}
static size_t body(char *data,size_t size,size_t count,void *user) {
    GString *response=user;
    if (size && count>MAX_RESPONSE/size) return 0;
    size_t n=size*count;
    if (response->len+n>MAX_RESPONSE || memchr(data,0,n)) return 0;
    g_string_append_len(response,data,n); return n;
}
static int bound_socket(void *data,curl_socket_t fd,curlsocktype purpose) {
    (void)purpose; const char *iface=data;
    return setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,iface,strlen(iface)+1)==0 ? CURL_SOCKOPT_OK:CURL_SOCKOPT_ERROR;
}
void exit_probe_run(ExitProbe *p,const char *iface,const char *dns,int family) {
    exit_probe_clear(p); p->family=family;
    g_autoptr(GError) error=NULL;
    g_autofree char *address=NULL,*binding=NULL,*resolve=NULL,*url=NULL;
    guint index=valid_iface(iface) ? if_nametoindex(iface):0;
    if (!index) { p->detail=g_strdup("VPN 接口不存在，未发出探测"); goto done; }
    address=resolve_vpn(iface,dns,family,&error);
    if (!address) { p->detail=g_strdup(error ? error->message:"VPN DNS 失败"); goto done; }
    CURL *curl=curl_easy_init();
    if (!curl) { p->detail=g_strdup("无法初始化 HTTPS 探测"); goto done; }
    binding=g_strdup_printf("if!%s",iface);
    resolve=g_strdup_printf("%s:443:%s%s%s",check_host(family),family==6 ? "[":"",address,family==6 ? "]":"");
    url=g_strdup_printf("https://%s/json",check_host(family));
    struct curl_slist *hosts=curl_slist_append(NULL,resolve);
    GString *response=g_string_new(NULL); char curl_error[CURL_ERROR_SIZE]={0};
    CURLcode code=CURLE_OK;
#define SET(option,value) do { if (code==CURLE_OK) code=curl_easy_setopt(curl,option,value); } while (0)
    SET(CURLOPT_URL,url); SET(CURLOPT_PROTOCOLS_STR,"https");
    SET(CURLOPT_PROXY,""); SET(CURLOPT_NOPROXY,"*");
    SET(CURLOPT_INTERFACE,binding); SET(CURLOPT_SOCKOPTFUNCTION,bound_socket); SET(CURLOPT_SOCKOPTDATA,(void*)iface);
    SET(CURLOPT_RESOLVE,hosts); SET(CURLOPT_IPRESOLVE,family==6 ? CURL_IPRESOLVE_V6:CURL_IPRESOLVE_V4);
    SET(CURLOPT_SSL_VERIFYPEER,1L); SET(CURLOPT_SSL_VERIFYHOST,2L);
    SET(CURLOPT_FOLLOWLOCATION,0L); SET(CURLOPT_CONNECTTIMEOUT_MS,2500L); SET(CURLOPT_TIMEOUT_MS,4000L);
    SET(CURLOPT_NOSIGNAL,1L); SET(CURLOPT_WRITEFUNCTION,body); SET(CURLOPT_WRITEDATA,response); SET(CURLOPT_ERRORBUFFER,curl_error);
    SET(CURLOPT_USERAGENT,"nmctl-exit-check/1"); SET(CURLOPT_FRESH_CONNECT,1L); SET(CURLOPT_FORBID_REUSE,1L);
#undef SET
    if (!hosts) code=CURLE_OUT_OF_MEMORY;
    if (code==CURLE_OK) code=curl_easy_perform(curl);
    long status=0; curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status);
    if (if_nametoindex(iface)!=index) p->detail=g_strdup("探测期间 VPN 接口已更换，结果作废");
    else if (code!=CURLE_OK) p->detail=g_strdup_printf("HTTPS 探测未成功：%s",*curl_error ? curl_error:curl_easy_strerror(code));
    else if (status!=200) p->detail=g_strdup_printf("出口查询返回 HTTP %ld",status);
    else if (!exit_probe_parse(p,response->str,family,&error)) p->detail=g_strdup(error->message);
    else p->detail=g_strdup("绑定 VPN 的 HTTPS 探测成功，Mullvad 已识别出口；不代表所有目的地或设备 DNS 已验证");
    curl_slist_free_all(hosts); curl_easy_cleanup(curl); g_string_free(response,TRUE);
done:
    p->at=g_get_monotonic_time();
    g_message("phase=exit-probe family=%d result=%s ip=%s detail=%s",family,p->ok ? "verified":"unknown",p->ip ?: "",p->detail ?: "");
}
GVariant *exit_probe_variant(const ExitProbe *p,gint64 now) {
    GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
    gboolean recent=p->at>0 && now>=p->at && now-p->at<EXIT_PROBE_TTL;
    g_variant_builder_add(&b,"{sv}","Status",g_variant_new_string(recent && p->ok ? "verified":"unknown"));
    g_variant_builder_add(&b,"{sv}","IP",g_variant_new_string(recent ? (p->ip ?: ""):""));
    g_variant_builder_add(&b,"{sv}","At",g_variant_new_int64(p->at));
    g_variant_builder_add(&b,"{sv}","Detail",g_variant_new_string(recent ? (p->detail ?: "未探测"):"等待新的出口探测"));
    return g_variant_builder_end(&b);
}
