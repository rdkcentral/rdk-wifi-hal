/************************************************************************
* If not stated otherwise in this file or this component's LICENSE
* file the following copyright and licenses apply:
*
* Copyright 2024 RDK Management
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*
* Some material is:
* Copyright (c) 2002-2015, Jouni Malinen j@w1.fi
* Copyright (c) 2003-2004, Instant802 Networks, Inc.
* Copyright (c) 2005-2006, Devicescape Software, Inc.
* Copyright (c) 2007, Johannes Berg johannes@sipsolutions.net
* Copyright (c) 2009-2010, Atheros Communications
* Licensed under the BSD-3 License
**************************************************************************/

#include "wifi_hal.h"
#include "wifi_hal_priv.h"
#include <net/if.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define NULL_CHAR '\0'
#define NEW_LINE '\n'
#define MAX_BUF_SIZE 128
#define MAX_CMD_SIZE 1024
#define BPI_LEN_64 64
#define BPI_LEN_32 32
#define BPI_LEN_16 16
#define BPI_LEN_8 8
#define MAX_KEYPASSPHRASE_LEN 129
#define MAX_SSID_LEN 33
#define INVALID_KEY  "12345678"

int wifi_nvram_defaultRead(char *in,char *out);
int _syscmd(char *cmd, char *retBuf, int retBufSize);

typedef struct {
    mac_address_t *macs;
    unsigned int num;
} sta_list_t;

int wifi_nvram_defaultRead(char *in,char *out)
{
    char buf[MAX_BUF_SIZE]={'\0'};
    char cmd[MAX_CMD_SIZE]={'\0'};
    char *position;

    snprintf(cmd,MAX_CMD_SIZE,"grep '%s=' /nvram/wifi_defaults.txt",in);
    if(_syscmd(cmd,buf,sizeof(buf)) == -1)
    {
        wifi_hal_dbg_print("\nError %d:%s:%s\n",__LINE__,__func__,__FILE__);
        return -1;
    }

    if (buf[0] == NULL_CHAR)
        return -1;
    position = buf;
    while(*position != NULL_CHAR)
    {
        if (*position == NEW_LINE)
        {
            *position = NULL_CHAR;
            break;
        }
        position++;
    }
    position = strchr(buf, '=');
    if (position == NULL)
    {
        wifi_hal_dbg_print("Line %d: invalid line '%s'",__LINE__, buf);
        return -1;
    }
    *position = NULL_CHAR;
    position++;
    strncpy(out,position,strlen(position)+1);
    return 0; 
}

static int json_parse_backhaul_keypassphrase(char *backhaul_keypassphrase)
{
    return json_parse_string(EM_CFG_FILE, "Backhaul_KeyPassphrase", backhaul_keypassphrase,
        MAX_KEYPASSPHRASE_LEN);
}

static int json_parse_backhaul_ssid(char *backhaul_ssid)
{
    return json_parse_string(EM_CFG_FILE, "Backhaul_SSID", backhaul_ssid, MAX_SSID_LEN);
}

int platform_pre_init()
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_post_init(wifi_vap_info_map_t *vap_map)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    system("brctl addif brlan0 wifi0");
    system("brctl addif brlan0 wifi1");
    system("brctl addif brlan0 wifi2");
    return 0;
}


int platform_set_radio(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_set_radio_pre_init(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_create_vap(wifi_radio_index_t index, wifi_vap_info_map_t *map)
{
    if (map == NULL) {
        wifi_hal_error_print("%s:%d: wifi_vap_info_map_t *map is NULL\n", __func__, __LINE__);
        return -1;
    }
    if (map->num_vaps > MAX_NUM_VAP_PER_RADIO) {
        wifi_hal_error_print("%s:%d: invalid num_vaps %u\n", __func__, __LINE__, map->num_vaps);
        return -1;
    }

#if (HOSTAPD_VERSION >= 211)
    wifi_vap_info_t *vap;
    wifi_interface_info_t *interface;
    struct hostapd_data *hapd, *link_bss;

    for (unsigned int i = 0; i < map->num_vaps; i++) {
        vap = &map->vap_array[i];
        if (vap->vap_mode != wifi_vap_mode_ap) {
            continue;
        }

        interface = get_interface_by_vap_index(vap->vap_index);
        if (interface == NULL) {
            wifi_hal_error_print("%s:%d: failed to get interface for vap_index %d\n", __func__,
                __LINE__, vap->vap_index);
            continue;
        }

        if (!interface->vap_info.u.bss_info.enabled) {
            continue;
        }

        if (interface->u.ap.conf.disable_11be) {
            continue;
        }

        if (!wifi_hal_is_mld_enabled(interface)) {
            continue;
        }

        /* beacon has to be set twice to make it broadcast */
        hapd = &interface->u.ap.hapd;
        if (hapd->mld == NULL) {
            wifi_hal_error_print("%s:%d: no mld for vap_index %d\n", __func__, __LINE__, vap->vap_index);
            continue;
        }
        for_each_mld_link(link_bss, hapd) {
            if (ieee802_11_set_beacon(link_bss) != 0) {
                wifi_hal_error_print("%s:%d: Failed to set beacon for interface: %s link id: %d\n",
                    __func__, __LINE__, wifi_hal_get_interface_name(interface),
                    link_bss->mld_link_id);
                return -1;
            }
        }
    }
#endif
    return 0;
}

int nvram_get_radio_enable_status(bool *radio_enable, int radio_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int nvram_get_vap_enable_status(bool *vap_enable, int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int nvram_get_current_security_mode(wifi_security_modes_t *security_mode,int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_get_keypassphrase_default(char *password, int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);  
    /* if the vap_index is that of mesh STA then try to obtain the ssid from
       /nvram/EasymeshCfg.json file */
    if (is_wifi_hal_vap_mesh_sta(vap_index)) {
        if (!json_parse_backhaul_keypassphrase(password)) {
            wifi_hal_dbg_print("%s:%d, read password from jSON file\n", __func__, __LINE__);
            return 0;
        }
    }
    /*password is not sensitive,won't grant access to real devices*/ 
    wifi_nvram_defaultRead("bpi_wifi_password",password);
    if (strlen(password) == 0) {
        wifi_hal_error_print("%s:%d nvram default password not found, "
                             "enforced alternative default password\n",
            __func__, __LINE__);
        strncpy(password, INVALID_KEY, strlen(INVALID_KEY) + 1);
    }
    return 0;
}

int platform_get_ssid_default(char *ssid, int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n", __func__, __LINE__);
    /* if the vap_index is that of mesh STA or mesh backhaul then try to obtain the ssid from
       /nvram/EasymeshCfg.json file */
    if (is_wifi_hal_vap_mesh_sta(vap_index)) {
        if (!json_parse_backhaul_ssid(ssid)) {
            wifi_hal_dbg_print("%s:%d, read SSID:%s from jSON file\n", __func__, __LINE__, ssid);
            return 0;
        }
    }
    char serial[BPI_LEN_8] = {0};
    FILE *fp = NULL;
    size_t bytes_read = 0;

    if((fp = fopen("/nvram/serial_number.txt", "rb")) != NULL)
    {
        if(fseek(fp, -7, SEEK_END))
        {
            wifi_hal_dbg_print("%s:%d, fseek() failed \n", __func__, __LINE__);
	        fclose(fp);
	        return -1;
        }
	    bytes_read = fread(serial, 1, sizeof(serial)-1, fp);
	    fclose(fp);
	    if(!bytes_read)
	        return -1;
	    serial[strcspn(serial, "\n")] = 0;
	    wifi_hal_dbg_print("%s:%d, appending serial is :%s \n", __func__, __LINE__, serial);
    }
#ifdef CONFIG_GENERIC_MLO
    snprintf(ssid, BPI_LEN_32, "BPI-RDKB-MLO-AP-%s", serial);
#else    
    snprintf(ssid, BPI_LEN_32, "BPI_RDKB-AP%d-%s", vap_index, serial);
#endif    
    return 0;
}

int platform_get_wps_pin_default(char *pin)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);  
    wifi_nvram_defaultRead("wps_pin",pin);
    return 0;
}

int platform_wps_event(wifi_wps_event_t data)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);  
    return 0;
}

int platform_get_country_code_default(char *code)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);  
    strcpy(code,"US");
    return 0;
}

int nvram_get_current_password(char *l_password, int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
    /*password is not sensitive,won't grant access to real devices*/ 
    wifi_nvram_defaultRead("bpi_wifi_password",l_password);
    return 0;
}

int nvram_get_current_ssid(char *l_ssid, int vap_index)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
#ifdef CONFIG_GENERIC_MLO    
    snprintf(l_ssid, BPI_LEN_16, "BPI-RDKB-MLO-AP");
#else    
    snprintf(l_ssid,BPI_LEN_16,"BPI_RDKB-AP%d",vap_index);
#endif    
    return 0;
}

#if defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
static bool has_config_changed(wifi_vap_info_t *current_config, wifi_vap_info_t *new_config)
{
    return ((current_config->u.bss_info.mld_info.common_info.mld_enable !=
                new_config->u.bss_info.mld_info.common_info.mld_enable) ||
        (current_config->u.bss_info.enabled != new_config->u.bss_info.enabled));
}
#endif /* CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO */

int platform_pre_create_vap(wifi_radio_index_t index, wifi_vap_info_map_t *map)
{
    char output_val[BPI_LEN_32] = { 0 };
    int i = 0;
    wifi_vap_info_t *vap = NULL;
    wifi_interface_info_t *interface = NULL;

    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);

    if (map == NULL)
    {
        wifi_hal_dbg_print("%s:%d: wifi_vap_info_map_t *map is NULL \n", __func__, __LINE__);
        return -1;
    }
    for (i = 0; i < map->num_vaps; i++)
    {
        if (map->vap_array[i].vap_mode == wifi_vap_mode_ap)
        {
            if ((get_security_mode_support_radius(map->vap_array[i].u.bss_info.security.mode)) ||
                is_wifi_hal_vap_lnf_radius(map->vap_array[i].vap_index) ||
                is_wifi_hal_vap_hotspot_secure(map->vap_array[i].vap_index)) {
                /* Set Default Primary RADIUS Configurations if not already configured */
                if (strcmp(map->vap_array[i].u.bss_info.security.u.radius.ip, "0.0.0.0") == 0) {
                    wifi_nvram_defaultRead("radius_s_ip",map->vap_array[i].u.bss_info.security.u.radius.ip);
                    wifi_nvram_defaultRead("radius_s_port",output_val);
                    map->vap_array[i].u.bss_info.security.u.radius.port = atoi(output_val);
                    wifi_nvram_defaultRead("radius_key",map->vap_array[i].u.bss_info.security.u.radius.key);
                }
                /* Set Default Secondary RADIUS Configurations if not already configured */
                if (strcmp(map->vap_array[i].u.bss_info.security.u.radius.s_ip, "0.0.0.0") == 0) {
                    wifi_nvram_defaultRead("radius_s_ip",map->vap_array[i].u.bss_info.security.u.radius.s_ip);
                    wifi_nvram_defaultRead("radius_s_port",output_val);
                    map->vap_array[i].u.bss_info.security.u.radius.s_port = atoi(output_val);
                    wifi_nvram_defaultRead("radius_key",map->vap_array[i].u.bss_info.security.u.radius.s_key);
                }
                wifi_hal_dbg_print("%s:%d: Primary RADIUS server IP address:%s Port:%d \n Secondary RADIUS server IP address:%s Port:%d \n",
                    __func__, __LINE__, map->vap_array[i].u.bss_info.security.u.radius.ip, map->vap_array[i].u.bss_info.security.u.radius.port,
                    map->vap_array[i].u.bss_info.security.u.radius.s_ip, map->vap_array[i].u.bss_info.security.u.radius.s_port);
            }
        }
    }

    for (unsigned int i = 0; i < map->num_vaps; i++) {
        vap = &map->vap_array[i];
        if (vap->vap_mode != wifi_vap_mode_ap) {
            continue;
        }

        interface = get_interface_by_vap_index(vap->vap_index);
        if (interface == NULL) {
            wifi_hal_error_print("%s:%d: failed to get interface for vap_index %d\n", __func__,
                __LINE__, vap->vap_index);
            continue;
        }

        if (interface->vap_info.vap_mode != wifi_vap_mode_ap) {
            continue;
        }

#if defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
        /* Non-EHT radios cannot host an MLD link, including on later VAP updates. */
        wifi_radio_info_t *radio = get_radio_by_rdk_index(index);
        if (radio == NULL) {
            wifi_hal_error_print("%s:%d: radio index %d not found\n", __func__, __LINE__, index);
            return -1;
        }
        if ((radio->oper_param.variant & WIFI_80211_VARIANT_BE) == 0) {
            vap->u.bss_info.mld_info.common_info.mld_enable = false;
        }

        // Prevent modifications of MLD_Addr and link ID
        memcpy(vap->u.bss_info.mld_info.common_info.mld_addr,
            interface->vap_info.u.bss_info.mld_info.common_info.mld_addr, sizeof(mac_address_t));
        vap->u.bss_info.mld_info.common_info.mld_link_id =
            interface->vap_info.u.bss_info.mld_info.common_info.mld_link_id;

        if (has_config_changed(&interface->vap_info, vap) == false ||
            (interface->u.ap.conf.disable_11be == true) ||
            (interface->vap_info.vap_mode != wifi_vap_mode_ap)) {
            continue;
        }

        // Evaluate the current state vs incoming - do not alter incoming mld_enable or VAP enable
        bool is_mlo_enabled = interface->vap_info.u.bss_info.enabled && wifi_hal_is_mld_enabled(interface);
        bool should_enable_mlo = vap->u.bss_info.enabled && vap->u.bss_info.mld_info.common_info.mld_enable;

        // Verify the incoming params against current MLD state
        if (is_mlo_enabled == true && should_enable_mlo == false) {
            if (teardown_mlo_vap(interface) != 0) {
                wifi_hal_error_print("%s:%d: Failed to teardown link for MLD ID %d on VAP idx %d\n",
                    __func__, __LINE__, vap->u.bss_info.mld_info.common_info.mld_id,
                    vap->vap_index);
                return -1;
            }

            // Before possibly disabling MLD on interface, get the new first interface.
            // Currently OneWifi allows for improper config on Bpi where mld_enable is true
            // even if VAP has been disabled.
            wifi_interface_info_t *first_interface = wifi_hal_get_first_mld_interface(interface);

            // We need to update data now since at this point vap_info is not yet copied
            interface->vap_info.u.bss_info.mld_info.common_info.mld_enable =
                vap->u.bss_info.mld_info.common_info.mld_enable;
            interface->vap_info.u.bss_info.enabled = vap->u.bss_info.enabled;
            interface->vap_info.u.bss_info.mld_info.common_info.mld_link_id = UNDEFINED_MLD_LINK_ID;

            //TODO: Above order - first getting interface, then changing the mld_enable/enabled values
            //seems weird but it is important, as wifi_hal_get_first_mld_interface due to its structure
            //may return invalid value in some cases. Also, Currently NULL here means there was an
            //error. This function should be reworked in future.
            if (first_interface == NULL) {
                 wifi_hal_error_print("%s:%d: Failed to determine first MLD interface for %s\n",
                     __func__, __LINE__, interface->mld_name);
                 return -1;
            }

            // Reload to update MLD
            if (first_interface->u.ap.hapd.mld != NULL &&
                hostapd_mld_is_first_bss(&first_interface->u.ap.hapd)) {
                if (reload_vap_configuration(first_interface) != 0) {
                    wifi_hal_error_print(
                        "%s:%d: Failed to reload VAP configuration for MLD ID %d\n", __func__,
                        __LINE__, interface->vap_info.u.bss_info.mld_info.common_info.mld_id);
                    return -1;
                }
            }

            // If first interface does not have MLD, then MLD is gone.
            if (first_interface->u.ap.hapd.mld == NULL) {
                if (nl80211_interface_enable(interface->mld_name, false) < 0) {
                    wifi_hal_error_print("%s:%d: Failed to enable MLD interface %s\n", __func__,
                        __LINE__, interface->mld_name);
                    return -1;
                }
            }

        } else if (is_mlo_enabled == false && should_enable_mlo == true) {
            // We need to update data now since at this point vap_info is not yet copied
            interface->vap_info.u.bss_info.mld_info.common_info.mld_enable =
                vap->u.bss_info.mld_info.common_info.mld_enable;
            interface->vap_info.u.bss_info.enabled = vap->u.bss_info.enabled;

            if (setup_mlo_vap(interface, vap) != 0) {
                wifi_hal_error_print("%s:%d: Failed to setup link for MLD ID %d with VAP idx %d\n",
                    __func__, __LINE__, vap->u.bss_info.mld_info.common_info.mld_id,
                    vap->vap_index);
                return -1;
            }

            if (reload_vap_configuration(interface) != 0) {
                wifi_hal_error_print("%s:%d: Failed to reload MLD ID %d \n", __func__, __LINE__,
                    vap->u.bss_info.mld_info.common_info.mld_id);
                return -1;
            }
        }

        // Update MLD_Addr and link ID
        memcpy(vap->u.bss_info.mld_info.common_info.mld_addr,
            interface->vap_info.u.bss_info.mld_info.common_info.mld_addr, sizeof(mac_address_t));
        vap->u.bss_info.mld_info.common_info.mld_link_id =
            interface->vap_info.u.bss_info.mld_info.common_info.mld_link_id;
#endif // CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO
    }
    return 0;
}

int platform_flags_init(int *flags)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
    *flags = PLATFORM_FLAGS_STA_INACTIVITY_TIMER | PLATFORM_FLAGS_CONTROL_PORT_FRAME;
    return 0;
}

int platform_get_aid(void* priv, u16* aid, const u8* addr)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_free_aid(void* priv, u16* aid)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_sync_done(void* priv)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_get_channel_bandwidth(wifi_radio_index_t index,  wifi_channelBandwidth_t *channelWidth)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_get_chanspec_list(unsigned int radioIndex, wifi_channelBandwidth_t bandwidth, const wifi_channels_list_t *channels, char *buff)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_set_acs_exclusion_list(wifi_radio_index_t index,char *buff)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_update_radio_presence(void)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int nvram_get_mgmt_frame_power_control(int vap_index, int* output_dbm)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);    
    return 0;
}

int platform_set_txpower(void* priv, uint txpower)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
    return 0;
}

int platform_set_offload_mode(void* priv, uint offload_mode)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
    return RETURN_OK;
}

int platform_get_radius_key_default(char *radius_key)
{
    wifi_hal_dbg_print("%s:%d \n",__func__,__LINE__);
    wifi_nvram_defaultRead("radius_key",radius_key);
    return 0;	
}

int platform_get_acl_num(int vap_index, uint *acl_count)
{
    return 0;
}

int platform_get_vendor_oui(char *vendor_oui, int vendor_oui_len)
{
    return -1;
}

int platform_set_neighbor_report(uint index, uint add, mac_address_t mac)
{
    return 0;
}

int platform_get_radio_phytemperature(wifi_radio_index_t index,
    wifi_radioTemperature_t *radioPhyTemperature)
{
    return 0;
}

int platform_set_dfs(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    return 0;
}

int wifi_startNeighborScan(INT apIndex, wifi_neighborScanMode_t scan_mode, INT dwell_time, UINT chan_num, UINT *chan_list)
{
    return wifi_hal_startNeighborScan(apIndex, scan_mode, dwell_time, chan_num, chan_list);
}

int wifi_getNeighboringWiFiStatus(INT radio_index, wifi_neighbor_ap2_t **neighbor_ap_array, UINT *output_array_size)
{
    return wifi_hal_getNeighboringWiFiStatus(radio_index, neighbor_ap_array, output_array_size);
}

int wifi_setQamPlus(void *priv)
{
    return 0;
}

int wifi_setApRetrylimit(void *priv)
{
    return 0;
}

int platform_get_radio_caps(wifi_radio_index_t index)
{
#ifdef CONFIG_IEEE80211BE
#if HOSTAPD_VERSION >= 211
    wifi_radio_info_t *radio;
    wifi_interface_info_t *interface;
    wifi_multi_link_modes_t mld_oper_cap = 0;
    BOOL tid_negotiation = false;
    u16 eml_capa = 0, mld_capa_and_ops = 0;
    unsigned int i;
    BOOL ap_ext_capa_present = false;

    radio = get_radio_by_rdk_index(index);
    if (radio == NULL) {
        wifi_hal_dbg_print("%s:%d failed to get radio for index\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    for (i = 0; i < radio->driver_data.num_iface_ext_capa; i++) {
        if (radio->driver_data.iface_ext_capa[i].iftype == NL80211_IFTYPE_AP) {
            ap_ext_capa_present = true;
            eml_capa = radio->driver_data.iface_ext_capa[i].eml_capa;
            mld_capa_and_ops = radio->driver_data.iface_ext_capa[i].mld_capa_and_ops;
            break;
        }
    }

    /* Fallback to UNSPECIFIED if AP-specific data is not present */
    if (!ap_ext_capa_present) {
        for (i = 0; i < radio->driver_data.num_iface_ext_capa; i++) {
            if (radio->driver_data.iface_ext_capa[i].iftype == NL80211_IFTYPE_UNSPECIFIED) {
                eml_capa = radio->driver_data.iface_ext_capa[i].eml_capa;
                mld_capa_and_ops = radio->driver_data.iface_ext_capa[i].mld_capa_and_ops;
                break;
            }
        }
    }

    wifi_get_mld_eml_cap(mld_capa_and_ops, eml_capa, &mld_oper_cap, &tid_negotiation);

    if (mld_capa_and_ops || eml_capa) {
        radio->driver_data.capa.flags2 |= WPA_DRIVER_FLAGS2_MLO;
    }

    radio->capab.TIDLinkMapNegotiation = tid_negotiation;
    radio->capab.mldOperationalCap = mld_oper_cap;

    for (interface = hash_map_get_first(radio->interface_map); interface != NULL;
        interface = hash_map_get_next(radio->interface_map, interface)) {

        if (interface->vap_info.vap_mode == wifi_vap_mode_sta) {
            continue;
        }

	struct hostapd_iface *iface = &interface->u.ap.iface;
        if (strstr(interface->vap_info.vap_name, "private_ssid_5g")) {
	    for (int i = 0; i < iface->num_hw_features; i++) {
                iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].eht_supported = true;
	    }
        } else if (strstr(interface->vap_info.vap_name, "private_ssid_6g")) {
	    for (int i = 0; i < iface->num_hw_features; i++) {
                iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].eht_supported = true;
	    }
        }
    }
#endif /* HOSTAPD_VERSION >= 211 */
#endif /* CONFIG_IEEE80211BE */
    return RETURN_OK;
}

int platform_get_reg_domain(wifi_radio_index_t radioIndex, UINT *reg_domain)
{
    return RETURN_OK;
}

int platform_set_beacon_prot(uint apIndex, bool isEnabled)
{
    return RETURN_OK;
}

INT wifi_sendActionFrameExt(INT apIndex, mac_address_t MacAddr, UINT frequency, UINT wait, UCHAR *frame, UINT len)
{
    int res = wifi_hal_send_mgmt_frame(apIndex, MacAddr, frame, len, frequency, wait);
    return (res == 0) ? WIFI_HAL_SUCCESS : WIFI_HAL_ERROR;
}

INT wifi_sendActionFrame(INT apIndex, mac_address_t MacAddr, UINT frequency, UCHAR *frame, UINT len)
{
    return wifi_sendActionFrameExt(apIndex, MacAddr, frequency, 0, frame, len);
}

INT wifi_getApManagementFramePowerControl(INT apIndex, INT *output_dBm)
{
    return 0;
}

INT wifi_getRadioChannelStats(INT radioIndex, wifi_channelStats_t *input_output_channelStats_array,
    INT array_size)
{
    return RETURN_OK;
}

static int get_sta_list_handler(struct nl_msg *msg, void *arg)
{
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    sta_list_t *sta_list = (sta_list_t *)arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse sta data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_MAC]) {
        sta_list->macs = realloc(sta_list->macs, (sta_list->num + 1) * sizeof(mac_address_t));
        if (sta_list->macs) {
            memcpy(sta_list->macs[sta_list->num], nla_data(tb[NL80211_ATTR_MAC]), sizeof(mac_address_t));
            sta_list->num++;
        }
    }

    return NL_OK;
}

static int get_sta_list(wifi_interface_info_t *interface, sta_list_t *sta_list)
{
    int ret;
    struct nl_msg *msg = NULL;

    msg = nl80211_drv_cmd_msg(g_wifi_hal.nl80211_id, interface, NLM_F_DUMP, NL80211_CMD_GET_STATION);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return -1;
    }

    ret = nl80211_send_and_recv(msg, get_sta_list_handler, sta_list, NULL, NULL);
    if (ret < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to execute NL command\n", __func__, __LINE__);
        return -1;
    }

    return 0;
}

static void set_wifi_standard_from_rate(struct nlattr **rate, char *cli_OperatingStandard)
{
#if defined(CONFIG_IEEE80211BE)
    if (rate[NL80211_RATE_INFO_EHT_MCS]) {
        snprintf(cli_OperatingStandard, BPI_LEN_64, "be");
    } else
#endif
    if (rate[NL80211_RATE_INFO_HE_MCS]) {
        snprintf(cli_OperatingStandard, BPI_LEN_64, "ax");
    } else if (rate[NL80211_RATE_INFO_VHT_MCS]) {
        snprintf(cli_OperatingStandard, BPI_LEN_64, "ac");
    } else if (rate[NL80211_RATE_INFO_MCS]) {
        snprintf(cli_OperatingStandard, BPI_LEN_64, "n");
    } else {
        cli_OperatingStandard[0] = '\0';
    }
}

/* Outcome of one station query. UNKNOWN means the link membership or the link counters of an MLD
 * VAP could not be read, so the query must fail rather than report a wrong or zero-filled sample.
 */
typedef enum {
    STA_LINK_UNKNOWN,
    STA_LINK_MATCHED,
    STA_LINK_EXCLUDED,
} sta_link_state_t;

/* Context shared with get_sta_stats_handler for one station query.
 * link_id is the AP MLD link of the queried VAP, or -1 when the VAP is not an MLD link. */
typedef struct {
    wifi_associated_dev3_t *dev;
    const unsigned char *requested_mac;
    int link_id;
    sta_link_state_t state;
} sta_stats_ctx_t;

#if HOSTAPD_VERSION >= 211 && defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
/* Select the counters of the affiliated STA for the queried AP MLD link.
 * For an MLD client the kernel returns the MLD address in NL80211_ATTR_MAC and one nested entry
 * per link in NL80211_ATTR_MLO_LINKS. Report the link address as the station address, keep the
 * MLD address in cli_MLDAddr and use the counters of this link only. Returns 1 when the link is
 * found, 0 when the link list is readable and has no link with this link_id (the client is not
 * associated on this VAP) and -1 when the link list is malformed, so membership is unknown. */
static int get_mld_link_sta_info(struct nlattr *mlo_links, int link_id, wifi_associated_dev3_t *dev,
    struct nlattr **link_sta_info)
{
    struct nlattr *link_nest;
    struct nlattr *link_mac = NULL;
    struct nlattr *sta_info = NULL;
    int rem_links;
    bool link_seen[MAX_NUM_MLD_LINKS] = { false };

    nla_for_each_nested(link_nest, mlo_links, rem_links) {
        struct nlattr *link_tb[NL80211_ATTR_MAX + 1] = {};
        struct nlattr *attr;
        int rem_attrs;
        uint8_t sta_link_id;
        bool has_link_id = false;

        /* Check attribute framing and reject duplicate link IDs before parsing. */
        nla_for_each_nested(attr, link_nest, rem_attrs) {
            if (nla_type(attr) == NL80211_ATTR_MLO_LINK_ID) {
                if (has_link_id) {
                    return -1;
                }
                has_link_id = true;
            }
        }
        if (rem_attrs != 0 ||
            nla_parse(link_tb, NL80211_ATTR_MAX, nla_data(link_nest), nla_len(link_nest), NULL) <
                0 ||
            link_tb[NL80211_ATTR_MLO_LINK_ID] == NULL ||
            nla_len(link_tb[NL80211_ATTR_MLO_LINK_ID]) != sizeof(uint8_t)) {
            return -1;
        }
        sta_link_id = nla_get_u8(link_tb[NL80211_ATTR_MLO_LINK_ID]);
        if (sta_link_id >= MAX_NUM_MLD_LINKS || link_seen[sta_link_id]) {
            return -1;
        }
        link_seen[sta_link_id] = true;
        if (sta_link_id != link_id) {
            continue;
        }
        if (link_tb[NL80211_ATTR_MAC] == NULL ||
            nla_len(link_tb[NL80211_ATTR_MAC]) != (int)sizeof(mac_address_t) ||
            is_zero_ether_addr(nla_data(link_tb[NL80211_ATTR_MAC]))) {
            return -1;
        }

        link_mac = link_tb[NL80211_ATTR_MAC];
        sta_info = link_tb[NL80211_ATTR_STA_INFO];
    }

    if (nla_len(mlo_links) == 0 || rem_links != 0) {
        return -1;
    }
    if (link_mac == NULL) {
        return 0;
    }
    dev->cli_MLDEnable = TRUE;
    memcpy(dev->cli_MLDAddr, dev->cli_MACAddress, sizeof(mac_address_t));
    memcpy(dev->cli_MACAddress, nla_data(link_mac), sizeof(mac_address_t));
    *link_sta_info = sta_info;
    return 1;
}
#endif /* HOSTAPD_VERSION >= 211 && CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO */

static int get_sta_stats_handler(struct nl_msg *msg, void *arg)
{
    sta_stats_ctx_t *ctx = (sta_stats_ctx_t *)arg;
    wifi_associated_dev3_t *dev = ctx->dev;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *stats[NL80211_STA_INFO_MAX + 1];
    struct nlattr *sta_info;
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    static struct nla_policy stats_policy[NL80211_STA_INFO_MAX + 1] = {
                [NL80211_STA_INFO_INACTIVE_TIME] = { .type = NLA_U32 },
                [NL80211_STA_INFO_RX_BYTES] = { .type = NLA_U32 },
                [NL80211_STA_INFO_TX_BYTES] = { .type = NLA_U32 },
                [NL80211_STA_INFO_RX_PACKETS] = { .type = NLA_U32 },
                [NL80211_STA_INFO_TX_PACKETS] = { .type = NLA_U32 },
                [NL80211_STA_INFO_TX_FAILED] = { .type = NLA_U32 },
                [NL80211_STA_INFO_TX_RETRIES] = { .type = NLA_U32 },
                [NL80211_STA_INFO_CONNECTED_TIME] = { .type = NLA_U32 },
                [NL80211_STA_INFO_TX_BITRATE] = { .type = NLA_NESTED },
                [NL80211_STA_INFO_RX_BITRATE] = { .type = NLA_NESTED },
                [NL80211_STA_INFO_STA_FLAGS] = { .minlen = sizeof(struct nl80211_sta_flag_update) },
                [NL80211_STA_INFO_RX_DROP_MISC] = { .type = NLA_U64 },
                [NL80211_STA_INFO_SIGNAL] = { .type = NLA_U8 },
    };
    struct nlattr *rate[NL80211_RATE_INFO_MAX + 1];
    static struct nla_policy rate_policy[NL80211_RATE_INFO_MAX + 1] = {
                [NL80211_RATE_INFO_BITRATE32] = { .type = NLA_U32 },
    };
    struct nl80211_sta_flag_update *sta_flags = NULL;
    bool mlo_reply = false;
    int stats_ret;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_error_print("%s:%d Failed to parse sta data\n", __func__, __LINE__);
        ctx->state = STA_LINK_UNKNOWN;
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_MAC] == NULL ||
        nla_len(tb[NL80211_ATTR_MAC]) != (int)sizeof(mac_address_t) ||
        memcmp(nla_data(tb[NL80211_ATTR_MAC]), ctx->requested_mac, sizeof(mac_address_t)) != 0) {
        wifi_hal_error_print("%s:%d Missing, invalid or mismatched station MAC\n", __func__,
            __LINE__);
        ctx->state = STA_LINK_UNKNOWN;
        return NL_SKIP;
    }

#if HOSTAPD_VERSION >= 211 && defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
    if (ctx->state == STA_LINK_UNKNOWN) {
        struct nlattr *attr;
        int rem_attrs;
        bool mlo_links_seen = false;
        nla_for_each_attr(attr, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), rem_attrs) {
            if (nla_type(attr) == NL80211_ATTR_MLO_LINKS) {
                if (mlo_links_seen) {
                    wifi_hal_error_print("%s:%d Duplicate MLO link list in station reply\n",
                        __func__, __LINE__);
                    return NL_SKIP;
                }
                mlo_links_seen = true;
            }
        }
        if (rem_attrs != 0) {
            wifi_hal_error_print("%s:%d Incomplete station reply attributes\n", __func__, __LINE__);
            return NL_SKIP;
        }
    }
    mlo_reply = tb[NL80211_ATTR_MLO_LINKS] != NULL;
    if (mlo_reply && ctx->link_id < 0) {
        wifi_hal_dbg_print("%s:%d Cannot select station stats without an AP link ID\n", __func__,
            __LINE__);
        ctx->state = STA_LINK_UNKNOWN;
        return NL_SKIP;
    }
#endif /* HOSTAPD_VERSION >= 211 && CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO */

    /* An MLD reply may carry link stats without the aggregate station info */
    if (!tb[NL80211_ATTR_STA_INFO] && !mlo_reply) {
        wifi_hal_error_print("%s:%d Failed to get sta info attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    memcpy(dev->cli_MACAddress, nla_data(tb[NL80211_ATTR_MAC]), sizeof(mac_address_t));

    /* Non-MLD VAP: the top-level station info already holds this VAP's counters.
     * MLD VAP: use the counters of the affiliated link, and skip the station
     * (state is not MATCHED) when the client has no link on this VAP. */
    sta_info = tb[NL80211_ATTR_STA_INFO];
    /* Authorization is station-wide; read it from the top-level info, when present, before
     * selecting link stats. */
    stats_ret = sta_info == NULL ?
        -1 :
        nla_parse_nested(stats, NL80211_STA_INFO_MAX, sta_info, stats_policy);
    if (stats_ret == 0 && stats[NL80211_STA_INFO_STA_FLAGS]) {
        sta_flags = nla_data(stats[NL80211_STA_INFO_STA_FLAGS]);
    }
#if HOSTAPD_VERSION >= 211 && defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
    if (mlo_reply) {
        int link_ret = get_mld_link_sta_info(tb[NL80211_ATTR_MLO_LINKS], ctx->link_id, dev,
            &sta_info);

        if (link_ret <= 0) {
            ctx->state = (link_ret == 0) ? STA_LINK_EXCLUDED : STA_LINK_UNKNOWN;
            return NL_SKIP;
        }
    }
#endif /* HOSTAPD_VERSION >= 211 && CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO */

    if (sta_info == NULL) {
        wifi_hal_dbg_print("%s:%d No station info attribute for sta, counters unavailable\n",
            __func__, __LINE__);
        return NL_SKIP;
    }

    if (mlo_reply) {
        struct nlattr *attr;
        int rem_attrs;
        nla_for_each_nested(attr, sta_info, rem_attrs) {}
        stats_ret = rem_attrs == 0 ?
            nla_parse_nested(stats, NL80211_STA_INFO_MAX, sta_info, stats_policy) :
            -1;
    }
    if (stats_ret != 0) {
        wifi_hal_error_print("%s:%d Failed to parse nested attributes\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (mlo_reply &&
        (!stats[NL80211_STA_INFO_RX_BYTES] || !stats[NL80211_STA_INFO_TX_BYTES] ||
            !stats[NL80211_STA_INFO_RX_PACKETS] || !stats[NL80211_STA_INFO_TX_PACKETS])) {
        wifi_hal_dbg_print("%s:%d Incomplete byte or packet counters for MLO link %d\n", __func__,
            __LINE__, ctx->link_id);
        ctx->state = STA_LINK_UNKNOWN;
        return NL_SKIP;
    }

    if (mlo_reply &&
        (sta_flags == NULL || !(sta_flags->mask & (1 << NL80211_STA_FLAG_AUTHORIZED))) &&
        stats[NL80211_STA_INFO_STA_FLAGS]) {
        sta_flags = nla_data(stats[NL80211_STA_INFO_STA_FLAGS]);
    }
    if (sta_flags != NULL) {
        dev->cli_AuthenticationState = sta_flags->mask & (1 << NL80211_STA_FLAG_AUTHORIZED) &&
            sta_flags->set & (1 << NL80211_STA_FLAG_AUTHORIZED);
    }

    if (mlo_reply && !stats[NL80211_STA_INFO_SIGNAL] && stats[NL80211_STA_INFO_CHAIN_SIGNAL]) {
        struct nlattr *chain_signal;
        int rem_chain, signal_sum = 0, chain_count = 0;
        nla_for_each_nested(chain_signal, stats[NL80211_STA_INFO_CHAIN_SIGNAL], rem_chain) {
            if (nla_len(chain_signal) == (int)sizeof(uint8_t)) {
                signal_sum += (int8_t)nla_get_u8(chain_signal);
                chain_count++;
            }
        }
        if (rem_chain == 0 && chain_count != 0) {
            dev->cli_RSSI = signal_sum / chain_count;
        }
    }

    ctx->state = STA_LINK_MATCHED;
    if (stats[NL80211_STA_INFO_RX_BYTES]) {
        dev->cli_BytesReceived = nla_get_u32(stats[NL80211_STA_INFO_RX_BYTES]);
    }
    if (stats[NL80211_STA_INFO_TX_BYTES]) {
        dev->cli_BytesSent = nla_get_u32(stats[NL80211_STA_INFO_TX_BYTES]);
    }
    if (stats[NL80211_STA_INFO_RX_PACKETS]) {
        dev->cli_PacketsReceived = nla_get_u32(stats[NL80211_STA_INFO_RX_PACKETS]);
    }
    if (stats[NL80211_STA_INFO_TX_PACKETS]) {
        dev->cli_PacketsSent = nla_get_u32(stats[NL80211_STA_INFO_TX_PACKETS]);
    }
    if (stats[NL80211_STA_INFO_TX_FAILED]) {
        dev->cli_ErrorsSent = nla_get_u32(stats[NL80211_STA_INFO_TX_FAILED]);
    }

    if (stats[NL80211_STA_INFO_RX_DROP_MISC]) {
        dev->cli_RxErrors = nla_get_u64(stats[NL80211_STA_INFO_RX_DROP_MISC]);
    }

    if (stats[NL80211_STA_INFO_TX_RETRIES]) {
        dev->cli_RetransCount = nla_get_u32(stats[NL80211_STA_INFO_TX_RETRIES]);
    }

    if (stats[NL80211_STA_INFO_SIGNAL]) {
        dev->cli_RSSI = (int8_t)nla_get_u8(stats[NL80211_STA_INFO_SIGNAL]);
    }

    if (stats[NL80211_STA_INFO_TX_BITRATE] &&
        nla_parse_nested(rate, NL80211_RATE_INFO_MAX, stats[NL80211_STA_INFO_TX_BITRATE], rate_policy) == 0) {
        if (rate[NL80211_RATE_INFO_BITRATE32]){
            dev->cli_LastDataDownlinkRate = nla_get_u32(rate[NL80211_RATE_INFO_BITRATE32]) * 100;
        }
        set_wifi_standard_from_rate(rate, dev->cli_OperatingStandard);
    }

    if (stats[NL80211_STA_INFO_RX_BITRATE] &&
        nla_parse_nested(rate, NL80211_RATE_INFO_MAX, stats[NL80211_STA_INFO_RX_BITRATE], rate_policy) == 0) {
        if (rate[NL80211_RATE_INFO_BITRATE32]) {
                dev->cli_LastDataUplinkRate = nla_get_u32(rate[NL80211_RATE_INFO_BITRATE32]) * 100;
        }
        // Wi-Fi Standard fallback from RX bitrate
        if (dev->cli_OperatingStandard[0] == '\0') {
            set_wifi_standard_from_rate(rate, dev->cli_OperatingStandard);
        }
    }

    return NL_OK;
}

/* Fill the stats of one station on this VAP. has_link_on_vap is set to false when the station is
 * a Client MLD that has no affiliated link on this VAP; the caller must then drop the entry.
 * Returns an error when the link membership of an MLD VAP could not be determined. */
static int get_sta_stats(wifi_interface_info_t *interface, mac_address_t mac,
    wifi_associated_dev3_t *dev, bool *has_link_on_vap)
{
    int ret;
    struct nl_msg *msg = NULL;
    sta_stats_ctx_t ctx = {
        .dev = dev,
        .requested_mac = mac,
        .link_id = -1,
        .state = STA_LINK_MATCHED,
    };

#if HOSTAPD_VERSION >= 211 && defined(CONFIG_IEEE80211BE) && defined(CONFIG_GENERIC_MLO)
    if (wifi_hal_is_mld_enabled(interface)) {
        int link_id = wifi_hal_get_mld_link_id(interface);
        ctx.state = STA_LINK_UNKNOWN;
        if (link_id != UNDEFINED_MLD_LINK_ID) {
            if (link_id < 0 || link_id >= MAX_NUM_MLD_LINKS) {
                wifi_hal_error_print("%s:%d Invalid MLD link ID %d\n", __func__, __LINE__, link_id);
                return -1;
            }
            ctx.link_id = link_id;
        }
    }
#endif /* HOSTAPD_VERSION >= 211 && CONFIG_IEEE80211BE && CONFIG_GENERIC_MLO */

    msg = nl80211_drv_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, NL80211_CMD_GET_STATION);
    if (msg == NULL) {
        wifi_hal_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return -1;
    }

    nla_put(msg, NL80211_ATTR_MAC, sizeof(mac_address_t), mac);

    ret = nl80211_send_and_recv(msg, get_sta_stats_handler, &ctx, NULL, NULL);
    if (ret != 0) {
        wifi_hal_error_print("%s:%d Failed to execute NL command\n", __func__, __LINE__);
        return -1;
    }

    /* Unknown membership could trigger a false steering disconnect, and zero counters would look
     * like a counter reset; fail so the caller keeps its last sample */
    if (ctx.state == STA_LINK_UNKNOWN) {
        wifi_hal_dbg_print("%s:%d MLO link %d membership or counters unavailable\n", __func__,
            __LINE__, ctx.link_id);
        return -1;
    }

    *has_link_on_vap = (ctx.state == STA_LINK_MATCHED);
    return 0;
}

INT wifi_getApAssociatedDeviceDiagnosticResult3(INT apIndex,
    wifi_associated_dev3_t **associated_dev_array, UINT *output_array_size)
{
    int ret;
    unsigned int i;
    unsigned int num_devs = 0;
    bool has_link_on_vap;
    sta_list_t sta_list = {};
    wifi_interface_info_t *interface;

    interface = get_interface_by_vap_index(apIndex);
    if (interface == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to get interface for index %d\n", __func__, __LINE__, apIndex);
        return -1;
    }

    ret = get_sta_list(interface, &sta_list);
    if (ret < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to get sta list\n", __func__, __LINE__);
        goto exit;
    }

    *associated_dev_array = sta_list.num ?
        calloc(sta_list.num, sizeof(wifi_associated_dev3_t)) : NULL;
    if (sta_list.num != 0 && *associated_dev_array == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to allocate associated device array\n", __func__,
            __LINE__);
        *output_array_size = 0;
        ret = -1;
        goto exit;
    }

    /* The station list of an MLD VAP can contain Client MLDs that are associated only on other
     * links. Fill the next free slot and advance num_devs only for stations that have a link on
     * this VAP, so the result holds no empty entries. */
    for (i = 0; i < sta_list.num; i++) {
        ret = get_sta_stats(interface, sta_list.macs[i], &(*associated_dev_array)[num_devs],
            &has_link_on_vap);
        if (ret < 0) {
            wifi_hal_stats_error_print("%s:%d Failed to get sta stats\n", __func__, __LINE__);
            free(*associated_dev_array);
            *associated_dev_array = NULL;
            *output_array_size = 0;
            goto exit;
        }
        if (has_link_on_vap) {
            num_devs++;
        } else {
            /* Clear the partially filled slot so it is reused by the next station */
            memset(&(*associated_dev_array)[num_devs], 0, sizeof(wifi_associated_dev3_t));
        }
    }
    if (num_devs == 0) {
        free(*associated_dev_array);
        *associated_dev_array = NULL;
    }
    *output_array_size = num_devs;

exit:
    free(sta_list.macs);
    return ret;
}

//--------------------------------------------------------------------------------------------------
INT wifi_getApEnable(INT apIndex, BOOL *output_bool)
{
    return RETURN_OK;
}

//--------------------------------------------------------------------------------------------------
INT wifi_setApIsolationEnable(INT apIndex, BOOL enable)
{
    return RETURN_ERR;
}

UINT wifi_freq_to_op_class(UINT freq)
{
    u8 op_class, channel;

    if (ieee80211_freq_to_channel_ext(freq, 0, 0, &op_class, &channel) == NUM_HOSTAPD_MODES){
        wifi_hal_error_print("%s:%d Failed to get op class for freq : %d\n", __func__, __LINE__, freq);
        return RETURN_ERR;
    }

    return op_class;
}

INT wifi_setProxyArp(INT apIndex, BOOL enabled)
{
    return 0;
}

INT wifi_setCountryIe(INT apIndex, BOOL enabled)
{
    return 0;
}

INT wifi_getLayer2TrafficInspectionFiltering(INT apIndex, BOOL *enabled)
{
    return 0;
}

INT wifi_getCountryIe(INT apIndex, BOOL *enabled)
{
    return 0;
}

INT wifi_getDownStreamGroupAddress(INT apIndex, BOOL *disabled)
{
    return 0;
}

INT wifi_getProxyArp(INT apIndex, BOOL *enabled)
{
    return 0;
}

//--------------------------------------------------------------------------------------------------
INT wifi_getBssLoad(INT apIndex, BOOL *enabled)
{
    return RETURN_ERR;
}

INT wifi_setDownStreamGroupAddress(INT apIndex, BOOL disabled)
{
    return 0;
}

INT wifi_setBssLoad(INT apIndex, BOOL enabled)
{
    return 0;
}

INT wifi_getApAssociatedClientDiagnosticResult(INT ap_index, char *key,wifi_associated_dev3_t *assoc)
{
    return RETURN_ERR;
}

INT wifi_setP2PCrossConnect(INT apIndex, BOOL disabled)
{
    return 0;
}

//--------------------------------------------------------------------------------------------------
INT wifi_setLayer2TrafficInspectionFiltering(INT apIndex, BOOL enabled)
{
    return RETURN_ERR;
}

INT wifi_pushApHotspotElement(INT apIndex, BOOL enabled)
{
    return 0;
}

INT wifi_applyGASConfiguration(wifi_GASConfiguration_t *input_struct)
{
    return 0;
}

INT wifi_steering_eventRegister(wifi_steering_eventCB_t event_cb)
{
    return RETURN_OK;
}

INT wifi_setApManagementFramePowerControl(INT apIndex, INT dBm)
{
    return 0;
}

#if defined(CONFIG_IEEE80211BE) && defined(CONFIG_MLO)
int nl80211_drv_mlo_msg(struct nl_msg *msg, struct nl_msg **msg_mlo, void *priv,
    struct wpa_driver_ap_params *params)
{
    (void)msg;
    (void)msg_mlo;
    (void)priv;
    (void)params;

    return 0;
}

int nl80211_send_mlo_msg(struct nl_msg *msg)
{
    (void)msg;

    return 0;
}
#endif /* CONFIG_IEEE80211BE && CONFIG_MLO */

#if defined(CONFIG_IEEE80211BE)
void wifi_drv_get_phy_eht_cap_mac(struct eht_capabilities *eht_capab, struct nlattr **tb)
{
    if (tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC] &&
        nla_len(tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC]) >= 2) {
        const u8 *pos;

        pos = nla_data(tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC]);
        eht_capab->mac_cap = WPA_GET_LE16(pos);
    }
}
#endif /* CONFIG_IEEE80211BE */

#if defined(CONFIG_IEEE80211BE) && defined(CONFIG_MLO)
int update_hostap_mlo(wifi_interface_info_t *interface)
{
#if (HOSTAPD_VERSION >= 211)
    // struct hostapd_bss_config *conf = NULL;
    struct hostapd_data *hapd, *first_link, *link_bss;

    if (!interface->vap_info.u.bss_info.enabled) {
        return 0;
    }

    if (interface->u.ap.conf.disable_11be) {
        return 0;
    }

    if (!wifi_hal_is_mld_enabled(interface)) {
        return 0;
    }

    hapd = &interface->u.ap.hapd;

    if (hapd->mld == NULL) {
        return 0;
    }

    wifi_hal_info_print("%s:%d: interface:%s link id:%d update MLD links\n", __func__, __LINE__,
        wifi_hal_get_interface_name(interface), wifi_hal_get_mld_link_id(interface));

    /* Links have been removed due to interface down-up. Re-add all links and enable them,
     * but enable the first link BSS before doing that. */
    first_link = hostapd_mld_is_first_bss(hapd) ? hapd : hostapd_mld_get_first_bss(hapd);

    if (hostapd_drv_link_add(first_link, first_link->mld_link_id, first_link->own_addr)) {
        wifi_hal_error_print("%s:%d: Failed to add link %d in MLD %s\n", __func__, __LINE__,
            first_link->mld_link_id, first_link->conf->iface);
        return -1;
    }

    /* Add other affiliated links */
    for_each_mld_link(link_bss, first_link) {
        if (link_bss == first_link) {
            continue;
        }

        if (hostapd_drv_link_add(link_bss, link_bss->mld_link_id, link_bss->own_addr)) {
            wifi_hal_error_print("%s:%d: Failed to add link %d in MLD %s\n", __func__, __LINE__,
                link_bss->mld_link_id, link_bss->conf->iface);
            return -1;
        }
    }

#endif
    return 0;
}
#endif /* CONFIG_IEEE80211BE && CONFIG_MLO */
