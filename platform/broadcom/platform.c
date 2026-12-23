/***************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2025 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 **************************************************************************/

#include <stddef.h>
#include "wifi_hal.h"
#define MAX_EMU_NEIGHBOR_AP_COUNT 64

#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
#include "typedefs.h"
#include "bcmwifi_channels.h"
#endif
#include "wifi_hal_priv.h"
#if defined(WLDM_21_2)
#include "wlcsm_lib_api.h"
#else
#include "nvram_api.h"
#endif // defined(WLDM_21_2)
#include "wlcsm_lib_wl.h"
#if defined(ENABLED_EDPD)
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#endif // defined(ENABLED_EDPD)

#include <sys/stat.h>
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT) || \
    defined(RDKB_ONE_WIFI_PROD) ||                                                              \
    ((defined(SCXER10_PORT) || defined(SKYSR213_PORT)) &&                                       \
        (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)))
#include <fcntl.h>
#include <rdk_nl80211_hal.h>
#include <semaphore.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
#elif (defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))) || defined(TCHCBRV2_PORT)
#include <rdk_nl80211_hal.h>
#endif /* TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXF10_PORT || TCHCBRV2_PORT ||
          RDKB_ONE_WIFI_PROD */

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(RDKB_ONE_WIFI_PROD) || \
    defined(XER2_PORT)
#undef ENABLE
#undef BW_20MHZ
#undef BW_40MHZ
#undef BW_80MHZ
#undef BW_160MHZ
#undef BW_320MHZ
#define wpa_ptk _wpa_ptk
#define wpa_gtk _wpa_gtk
#define mld_link_info _mld_link_info
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
#include <wifi-include/wlioctl.h>
#include <wifi-include/bcmtlv.h>
#include <wifi-include/bcmiov.h>
#elif defined(SKYSR213_PORT) || defined(SCXF10_PORT) || (defined(SCXER10_PORT) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)))
#include <wlioctl.h>
#include <wlioctl_defs.h>
#include <bcmtlv.h>
#include <bcmiov.h>
#else
#include <wifi/wlioctl.h>
#include <wifi/bcmtlv.h>
#include <wifi/bcmiov.h>
#endif
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT ||
       // SCXF10_PORT || RDKB_ONE_WIFI_PROD

/* For XER10 and XF10, MLO_ENAB is defined in CFLAGS in recipe appends */
#if defined(CONFIG_IEEE80211BE) && defined(XB10_PORT)
#define MLO_ENAB 1
#endif

/*
If include secure_wrapper.h, will need to convert other system calls with v_secure_system calls
#include <secure_wrapper.h>
*/
int v_secure_system(const char *command, ...);
FILE *v_secure_popen(const char *direction, const char *command, ...);
int v_secure_pclose(FILE *);

#if defined(SCXER10_PORT) && defined(CONFIG_IEEE80211BE) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
static bool l_eht_set = false;
static int l_eht_interface_count = 0;
bool (*g_eht_event_notify)(wifi_interface_info_t *interface) = NULL;

static bool platform_radio_state(wifi_radio_index_t index);
static bool platform_is_eht_enabled(wifi_radio_index_t index);
static bool platform_set_eht_hal_callback(wifi_interface_info_t *interface);
static void platform_wait_for_eht(void);
static void platform_create_bss_states_string(wifi_radio_index_t index, char *cmd, size_t size);
static void platform_set_eht(wifi_radio_index_t index, bool enable);
#endif

#define BUFFER_LENGTH_WIFIDB 256
#define BUFLEN_128  128
#define BUFLEN_256 256
#define BUFLEN_512 512
#define BUFLEN_1024 1024
#define WIFI_BLASTER_DEFAULT_PKTSIZE 1470
#define ACS_MAX_CHANNEL_WEIGHT 100
#define ACS_MIN_CHANNEL_WEIGHT 1
#define RADIO_INDEX_2G 0
#define RADIO_INDEX_5G 1
#define RADIO_INDEX_6G 2

#ifdef CONFIG_IEEE80211BE
#define USER_NVRAM_CHANGED      0x01
#define KERNEL_NVRAM_CHANGED    0x02
#endif

typedef struct wl_runtime_params {
    char *param_name;
    char *param_val;
    char *bss_default;
    int bss_ioctl;
}wl_runtime_params_t;

static wl_runtime_params_t g_wl_runtime_params[] = {
    {"he color_collision", "0x7", NULL, 0},
    {"nmode_protection_override", "0", "-1", 0},
    {"protection_control", "0", "2", WLC_SET_PROTECTION_CONTROL},
    {"gmode_protection_control", "0", "2", WLC_SET_PROTECTION_CONTROL},
	{"keep_ap_up", "1", NULL, 0}
};

#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
static bool needs_conf_mbssid_num_frames(int radio_index, int *mbssid_num_frames);
#endif
static bool needs_conf_split_assoc_req(uint vap_index, int hostap_mgt_frame_ctrl, int *assoc_ctrl);
#endif // FEATURE_HOSTAP_MGMT_FRAME_CTRL

static void set_wl_runtime_configs (const wifi_vap_info_map_t *vap_map);
static int get_chanspec_string(wifi_radio_operationParam_t *operationParam, char *chspec, wifi_radio_index_t index);
int sta_disassociated(int ap_index, char *mac, int reason);
int sta_deauthenticated(int ap_index, char *mac, int reason);
int sta_associated(int ap_index, wifi_associated_dev_t *associated_dev);
#if defined(ENABLED_EDPD) && !defined(XER2_PORT)
static int check_edpdctl_enabled();
static int check_dpd_feature_enabled();
static int enable_echo_feature_and_power_control_configs(void);
int platform_set_ecomode_for_radio(const int wl_idx, const bool eco_pwr_down);
int platform_set_gpio_config_for_ecomode(const int wl_idx, const bool eco_pwr_down);
#endif // defined(ENABLED_EDPD) && !defined(XER2_PORT)

#if defined(XER2_PORT) && defined(ENABLED_EDPD)
int platform_set_gpio_config_for_ecomode_xer2(const int wl_index, const bool EcoPowerDown);
#endif // defined(XER2_PORT) && defined (ENABLED_EDPD)

#ifdef CONFIG_IEEE80211BE
static void nvram_update_wl_mlo_config(unsigned int radio_index, int mld_link_id,
    int *nvram_changed);
#endif

#ifndef NEWPLATFORM_PORT
static char const *bss_nvifname[] = {
    "wl0",      "wl1",
    "wl0.1",    "wl1.1",
    "wl0.2",    "wl1.2",
    "wl0.3",    "wl1.3",
    "wl0.4",    "wl1.4",
    "wl0.5",    "wl1.5",
    "wl0.6",    "wl1.6",
    "wl0.7",    "wl1.7",
    "wl2",      "wl2.1",
    "wl2.2",    "wl2.3",
    "wl2.4",    "wl2.5",
    "wl2.6",    "wl2.7",
};  /* Indexed by apIndex */

static int get_ccspwifiagent_interface_name_from_vap_index(unsigned int vap_index, char *interface_name)
{
    // OneWifi interafce mapping with vap_index
    unsigned char l_index = 0;
    unsigned char total_num_of_vaps = 0;
    char *l_interface_name = NULL;
    wifi_radio_info_t *radio;

    for (l_index = 0; l_index < g_wifi_hal.num_radios; l_index++) {
        radio = get_radio_by_rdk_index(l_index);
        total_num_of_vaps += radio->capab.maxNumberVAPs;
    }

    if ((vap_index >= total_num_of_vaps) || (interface_name == NULL)) {
        wifi_hal_error_print("%s:%d: Wrong vap_index:%d \n",__func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    l_interface_name = bss_nvifname[vap_index];
    if(l_interface_name != NULL) {
        strncpy(interface_name, l_interface_name, (strlen(l_interface_name) + 1));
        wifi_hal_dbg_print("%s:%d: VAP index %d: interface name %s\n", __func__, __LINE__, vap_index, interface_name);
    } else {
        wifi_hal_error_print("%s:%d: Interface name not found:%d \n",__func__, __LINE__, vap_index);
        return RETURN_ERR;
    }
    return RETURN_OK;
}
#endif

#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
unsigned int convert_channelBandwidth_to_bcmwifibandwidth(wifi_channelBandwidth_t chanWidth)
{
    switch(chanWidth)
    {
        case WIFI_CHANNELBANDWIDTH_20MHZ:
            return WL_CHANSPEC_BW_20;
        case WIFI_CHANNELBANDWIDTH_40MHZ:
            return WL_CHANSPEC_BW_40;
        case WIFI_CHANNELBANDWIDTH_80MHZ:
            return WL_CHANSPEC_BW_80;
        case WIFI_CHANNELBANDWIDTH_160MHZ:
            return WL_CHANSPEC_BW_160;
        case WIFI_CHANNELBANDWIDTH_80_80MHZ: //Made obselete by Broadcom
            return WL_CHANSPEC_BW_8080;
#ifdef CONFIG_IEEE80211BE
        case WIFI_CHANNELBANDWIDTH_320MHZ:
            return WL_CHANSPEC_BW_320;
#endif
        default:
            wifi_hal_error_print("%s:%d Unable to find matching Broadcom bandwidth for incoming bandwidth = 0x%x\n",__func__,__LINE__,chanWidth);
    }
    return UINT_MAX;
}

unsigned int convert_radioindex_to_bcmband(unsigned int radioIndex)
{
    switch(radioIndex)
    {
        case 0:
            return WL_CHANSPEC_BAND_2G;
        case 1:
            return WL_CHANSPEC_BAND_5G;
        case 2:
            return WL_CHANSPEC_BAND_6G;
        default:
            wifi_hal_info_print("%s:%d There is no matching Broadcom Band for radioIndex %u\n",__func__,__LINE__,radioIndex);
    }
    return UINT_MAX;
}

void convert_from_channellist_to_chspeclist(unsigned int bw, unsigned int band, const wifi_channels_list_t *chanlist, char* output_chanlist)
{
    int channel_list[chanlist->num_channels];
    memcpy(channel_list,chanlist->channels_list,sizeof(channel_list));
    for(int i=0;i<chanlist->num_channels;i++)
    {
        char buff[8];
        chanspec_t chspec = wf_channel2chspec(channel_list[i],bw,band);
        snprintf(buff,sizeof(buff),"0x%x,",chspec);
        strcat(output_chanlist, buff);
    }
}
#endif

static void set_wl_runtime_configs (const wifi_vap_info_map_t *vap_map)
{
    if (NULL == vap_map) {
        wifi_hal_error_print("%s:%d: Invalid parameter error!!\n",__func__, __LINE__);
        return;
    }

    int wl_elems_index = 0;
    int radio_index = 0;
    int vap_index = 0;
    char sys_cmd[128] = {0};
    char interface_name[8] = {0};
    wifi_vap_info_t *vap = NULL;
    int no_of_elems = sizeof(g_wl_runtime_params) / sizeof(wl_runtime_params_t);

    /* Traverse through each radios and its vaps, and set configurations for private interfaces. */
    for(radio_index = 0; radio_index < g_wifi_hal.num_radios; radio_index++) {
        if (vap_map != NULL) {
            for(vap_index = 0; vap_index < vap_map->num_vaps; vap_index++) {
                vap = &vap_map->vap_array[vap_index];
                if (is_wifi_hal_vap_private(vap->vap_index)) {
                    memset (interface_name, 0 ,sizeof(interface_name));
                    get_interface_name_from_vap_index(vap->vap_index, interface_name);
                    for (wl_elems_index = 0; wl_elems_index < no_of_elems; wl_elems_index++) {
                        snprintf(sys_cmd, sizeof(sys_cmd), "wl -i %s %s %s", interface_name, g_wl_runtime_params[wl_elems_index].param_name, g_wl_runtime_params[wl_elems_index].param_val);
                        wifi_hal_dbg_print("%s:%d: wl sys_cmd = %s \n", __func__, __LINE__,sys_cmd);
                        system(sys_cmd);
                    }
                }
            }
            vap_map++;
        }
    }
}

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT)
#if defined WIFI_EMULATOR_CHANGE
#define SEM_NAME "/semlock"

int get_emu_neighbor_stats(uint radio_index, wifi_neighbor_ap2_t **neighbor_ap_array,
    uint *data_count)
{
    FILE *fp;
    char file_path[64];
    sem_t *sem;
    emu_neighbor_stats_t neighbor_header;
    wifi_neighbor_ap2_t *combined_data;
    uint existing_count = *data_count;

    wifi_hal_stats_dbg_print("%s:%d: Entered with radio_index = %u\n", __func__, __LINE__, radio_index);
    snprintf(file_path, sizeof(file_path), "/dev/shm/wifi_neighbor_ap_emu_%u", radio_index);

    if (access(file_path, F_OK) != 0) {
        return RETURN_OK;
    }

    sem = sem_open(SEM_NAME, 0);
    if (sem == SEM_FAILED) {
        wifi_hal_stats_error_print("%s:%d: Semaphore does not exist, emulation likely disabled.\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }

    if (sem_wait(sem) == -1) {
        wifi_hal_stats_error_print("%s:%d: Failed to acquire semaphore\n", __func__, __LINE__);
        sem_close(sem);
        return RETURN_ERR;
    }

    fp = fopen(file_path, "rb");
    if (fp == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to open file\n", __func__, __LINE__);
        sem_post(sem);
        sem_close(sem);
        return RETURN_ERR;
    }

    if (fread(&neighbor_header, sizeof(emu_neighbor_stats_t), 1, fp) != 1) {
        wifi_hal_stats_error_print("%s:%d: Failed to read header data\n", __func__, __LINE__);
        fclose(fp);
        sem_post(sem);
        sem_close(sem);
        return RETURN_ERR;
    }
    if (neighbor_header.neighbor_count > MAX_EMU_NEIGHBOR_AP_COUNT) {
        wifi_hal_stats_info_print("%s:%d: Invalid neighbor_count %u,reset into 64\n", __func__,
            __LINE__, neighbor_header.neighbor_count);
        neighbor_header.neighbor_count = MAX_EMU_NEIGHBOR_AP_COUNT;
    }

    combined_data = malloc(
        (existing_count + neighbor_header.neighbor_count) * sizeof(wifi_neighbor_ap2_t));
    if (combined_data == NULL) {
        wifi_hal_stats_error_print("%s:%d: Memory allocation for combined_data failed\n", __func__,
            __LINE__);
        fclose(fp);
        sem_post(sem);
        sem_close(sem);
        return RETURN_ERR;
    }

    if (existing_count > 0 && *neighbor_ap_array != NULL) {
        memcpy(combined_data, *neighbor_ap_array, existing_count * sizeof(wifi_neighbor_ap2_t));
        free(*neighbor_ap_array);
    }

    if (fread(combined_data + existing_count, sizeof(wifi_neighbor_ap2_t),
            neighbor_header.neighbor_count, fp) != neighbor_header.neighbor_count) {
        wifi_hal_stats_error_print("%s:%d: Failed to read neighbor data:\n", __func__, __LINE__);
        free(combined_data);
        fclose(fp);
        sem_post(sem);
        sem_close(sem);
        return RETURN_ERR;
    }

    *neighbor_ap_array = malloc(
        (existing_count + neighbor_header.neighbor_count) * sizeof(wifi_neighbor_ap2_t));
    if (*neighbor_ap_array == NULL) {
        wifi_hal_stats_error_print("%s:%d: Memory allocation for neighbor_ap_array failed\n", __func__,
            __LINE__);
        free(combined_data);
        fclose(fp);
        sem_post(sem);
        sem_close(sem);
        return RETURN_ERR;
    }

    memcpy(*neighbor_ap_array, combined_data,
        (existing_count + neighbor_header.neighbor_count) * sizeof(wifi_neighbor_ap2_t));
    *data_count = existing_count + neighbor_header.neighbor_count;
    free(combined_data);

    if (sem_post(sem) == -1) {
        wifi_hal_stats_error_print("%s:%d: Failed to release semaphore\n", __func__, __LINE__);
    }

    fclose(fp);
    sem_close(sem);
    return RETURN_OK;
}
#endif // WIFI_EMULATOR_CHANGE
#endif

INT wifi_startNeighborScan(INT apIndex, wifi_neighborScanMode_t scan_mode, INT dwell_time, UINT chan_num, UINT *chan_list)
{
    return wifi_hal_startNeighborScan(apIndex, scan_mode, dwell_time, chan_num, chan_list);
}

INT wifi_getNeighboringWiFiStatus(INT radio_index, wifi_neighbor_ap2_t **neighbor_ap_array,
    UINT *output_array_size)
{
    int ret;
    ret = wifi_hal_getNeighboringWiFiStatus(radio_index, neighbor_ap_array, output_array_size);
    if (ret == WIFI_HAL_NOT_READY) {
        return ret;
    } else if (ret == RETURN_ERR) {
        wifi_hal_stats_error_print("%s:%d: wifi_hal_getNeighboringWiFiStatus failed\n", __func__,
            __LINE__);
    }
#if defined WIFI_EMULATOR_CHANGE
    if (get_emu_neighbor_stats(radio_index, neighbor_ap_array, output_array_size) != RETURN_OK) {
        wifi_hal_stats_error_print("%s:%d: get_emu_neighbor_stats failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }
#endif // WIFI_EMULATOR_CHANGE
    return ret;
}

int sta_disassociated(int ap_index, char *mac, int reason)
{
    return 0;
}

int sta_deauthenticated(int ap_index, char *mac, int reason)
{
    return 0;
}

int sta_associated(int ap_index, wifi_associated_dev_t *associated_dev)
{
    return 0;
}

void prepare_param_name(char *dest, char *interface_name, char *prefix)
{
    memset(dest, 0, strlen(dest));

    strncpy(dest, interface_name, strlen(interface_name));
    strcat(dest, prefix);
}

void set_decimal_nvram_param(char *param_name, unsigned int value)
{
    char temp_buff[8];
    memset(temp_buff, 0 ,sizeof(temp_buff));

    snprintf(temp_buff, sizeof(temp_buff), "%d", value);
#if defined(WLDM_21_2)
    wlcsm_nvram_set(param_name, temp_buff);
#else
    nvram_set(param_name, temp_buff);
#endif // defined(WLDM_21_2)
}

void set_string_nvram_param(char *param_name, char *value)
{
#if defined(WLDM_21_2)
    wlcsm_nvram_set(param_name, value);
#else
    nvram_set(param_name, value);
#endif // defined(WLDM_21_2)
}

#if defined(MLO_ENAB)
#define MAX_MLO_RADIOS (4)

static int _platform_init_done = FALSE;
static int mlo_MAP = -1; /* Main AP index */
static int mlo_config[MAX_MLO_RADIOS] = { -1, -1, -1, -1 }; /* wl_mlo_config values */
static int mlo_radio_cnt = 0; /* Number of MLO radios */
static int mlo_radio_map = 0; /* Bitmap, set if a radio is MLO enabled */
static int mlo_init_map = -1; /* Bitmap, set if creatVAP is called to init this radio */
static int mld_vapidx[MLD_UNIT_COUNT][MAX_MLO_RADIOS];
static int _mld_enable[MLD_UNIT_COUNT] = { 0 };
static int _vap_enable[MAX_VAP] = { 0 };
static int _vap_mld_unit[MAX_VAP];
extern int wl_iovar_get(char *ifname, char *iovar, void *bufptr, int buflen);

static void get_ifname(int vap_index, char *ifname)
{
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, ifname);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, ifname);
#endif
}

static int is_mlo_radio(int radioIndex)
{
    if (mlo_MAP != -1 && (mlo_radio_map & (1 << radioIndex)))
        return TRUE;
    return FALSE;
}

static bool platform_is_vap_enabled(const wifi_vap_info_t *vap_info)
{
    if (vap_info == NULL) {
        wifi_hal_error_print("### %s: NULL vap ###\n", __func__);
        return false;
    }

    if (vap_info->vap_mode == wifi_vap_mode_ap) {
        return vap_info->u.bss_info.enabled;
    } else if (vap_info->vap_mode == wifi_vap_mode_sta) {
        return (vap_info->u.sta_info.enabled || vap_info->u.sta_info.ignite_enabled);
    }
    wifi_hal_error_print("### %s: vap_index=%d mode=%d not AP/STA  ###\n",
            __func__, vap_info->vap_index, vap_info->vap_mode);
    return false;
}

static bool platform_is_radio_enabled(int radio_index)
{
    wifi_radio_info_t *radio;

    radio = get_radio_by_rdk_index(radio_index);
    return (radio != NULL) ? radio->oper_param.enable : false;
}

#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
/*
 *  Any IOCTL that requires IF down shall be checked in this function.
 *  Please note that "wl -i wlX.Y down" is identical to "wl -i wlX down".
 *
 *  When wlX is down, the bss up/dn("wl -i wlX.Y bss") will also show down,
 *  but after "wl -i wlX up" it will be restored to its previous bss up/dn state.
 */
static bool platform_down_reqd(wifi_radio_index_t r_index, wifi_vap_info_map_t *map)
{
    int index, vap_index, ctrl;
    bool reqd = false;

    /* Check all params that require down for the given radio */
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
        reqd |= needs_conf_mbssid_num_frames(r_index, &ctrl);
        if (reqd)
            return reqd;
#endif

    /* Check all params that require down for the given VAPs */
    if (map == NULL)
        return reqd;
    for (index = 0; index < map->num_vaps; index++) {
        vap_index = map->vap_array[index].vap_index;

        reqd |= needs_conf_split_assoc_req(
            vap_index,map->vap_array[index].u.bss_info.hostap_mgt_frame_ctrl, &ctrl);
        if (reqd)
            break;
    }

    return reqd;
}
#endif //FEATURE_HOSTAP_MGMT_FRAME_CTRL

int platform_radio_up(int radio_index, bool up)
{
    int rc = 0, isup = 0;
    int i, ismlo, start, end, do_ioctl;
    char osifname[16], cmd[BUFLEN_256] = { 0 };

    if (radio_index < 0) {
        snprintf(cmd, sizeof(cmd), "wl -p %s", up ? "up" : "down");
        rc = system(cmd);
        wifi_hal_info_print("### %s: cmd=[%s] rc=%d ###\n", __func__, cmd, rc);
        return rc;
    }

    if (radio_index >= g_wifi_hal.num_radios) {
        wifi_hal_error_print("### %s: invalid %d up=%d ###\n", __func__, radio_index, up);
        return -1;
    }

    if ((ismlo = is_mlo_radio(radio_index)))
        start = 0, end = g_wifi_hal.num_radios - 1;	/* Check all radios */
    else
        start = end = radio_index;	/* Check this nonMLO radio only */

    for (i = start; i <= end; i++) {
        snprintf(osifname, sizeof(osifname), "wl%d", i);
        if (ismlo) {
            /* Skip ioctl for any non-MLO radio */
            if (is_mlo_radio(i) == FALSE)
                continue;
        }

        rc = wl_ioctl(osifname, WLC_GET_UP, &isup, sizeof(isup));
        if (rc < 0) {
            wifi_hal_error_print("%s:%d failed to get interface status up for %s, err: %d (%s)\n",
                __func__, __LINE__, osifname, errno, strerror(errno));
        }
        do_ioctl = (rc == 0 && isup != up) ? TRUE : FALSE;

        if (do_ioctl) {
            wifi_hal_info_print("### %s: %s ismlo=%d isup=%d up=%d ###\n", __func__,
                osifname, is_mlo_radio(i), isup, up);
            rc = wl_ioctl(osifname, up ? WLC_UP : WLC_DOWN, NULL, 0);
            if (rc < 0) {
                wifi_hal_error_print("%s:%d failed to set interface status up/down for %s, err: %d (%s)\n",
                    __func__,__LINE__, osifname, errno, strerror(errno));
            }
            snprintf(cmd, sizeof(cmd), "wl_ioctl %s %s", osifname, up ? "WLC_UP" : "WLC_DOWN"); /* For print */
            wifi_hal_info_print("### %s: cmd=[%s] rc=%d ###\n", __func__, cmd, rc);
        }
    }
    return rc;
}

int platform_bss_up(int vap_index, bool up)
{
    int rc = 0;
    char osifname[16] = { 0 }, cmd[BUFLEN_256] = { 0 };

    if (vap_index >= 0) {
        wifi_interface_info_t *interface = get_interface_by_vap_index(vap_index);

        if (up && interface != NULL && interface->repurposed_role_involved &&
            wifi_hal_is_private_2g_target(&interface->vap_info) &&
            (!interface->vap_info.u.bss_info.enabled || !interface->bss_started)) {
            wifi_hal_dbg_print("%s:%d: vap index:%d BSS kept down: enabled:%d bss_started:%d\n",
                __func__, __LINE__, vap_index, interface->vap_info.u.bss_info.enabled,
                interface->bss_started);
            _vap_enable[vap_index] = false;
            return RETURN_OK;
        }
        get_ifname(vap_index, osifname);
    }

    if (strcmp(osifname, "") == 0) {
        snprintf(cmd, sizeof(cmd), "wl -e bss %s", up ? "up" : "down");
        rc = system(cmd);
    } else {
        int isbssup, idx = -1;
        struct {
            int bsscfg_idx;
            int enable;
        } setbuf;

        rc = wl_iovar_getint(osifname, "bsscfg_idx", (int *)&idx);
        if (rc) {
            wifi_hal_info_print("### %s: %s get bsscfg_idx failed, rc=%d ###\n", __func__, osifname, rc);
            return rc;
        }
        rc = wl_iovar_getbuf(osifname, "bss", &idx, sizeof(idx), cmd, sizeof(cmd));
        if (rc) {
            wifi_hal_info_print("### %s: %s get bss failed, rc=%d ###\n", __func__, osifname, rc);
            return rc;
        }
        isbssup = *(int *)cmd;
        if (isbssup != up) {
            wifi_hal_info_print("### %s: %s isbssup=%d up=%d ###\n", __func__, osifname, isbssup, up);
            setbuf.bsscfg_idx = idx;
            setbuf.enable = up ? TRUE : FALSE;
            rc = wl_iovar_set(osifname, "bss", &setbuf, sizeof(setbuf));
            snprintf(cmd, sizeof(cmd), "wl_iovar bss %s", up ? "up" : "down"); /* For print */
        } else
            snprintf(cmd, sizeof(cmd), "%s bssup=%d up=%d NOP", osifname, isbssup, up);
    }
    wifi_hal_info_print("### %s: cmd=[%s] rc=%d ###\n", __func__, cmd, rc);
    return rc;
}

int platform_mlo_init(void)
{
    int i;
#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
    char *value = nvram_kget("wl_mlo_config");
#else
    char *value = nvram_get("wl_mlo_config");
#endif

    mlo_radio_cnt = mlo_radio_map = 0;
    mlo_MAP = mlo_init_map = -1;
    mlo_config[0] = mlo_config[1] = mlo_config[2] = mlo_config[3] = -1;
    if (value == NULL)
        return 0;

    if (sscanf(value, "%d %d %d %d", &mlo_config[0], &mlo_config[1], &mlo_config[2],
            &mlo_config[3]) != 4) {
        mlo_config[0] = mlo_config[1] = mlo_config[2] = mlo_config[3] = -1;
        return 0;
    }

    for (i = 0; i < MAX_MLO_RADIOS; i++) {
        char osifname[32];
        char buf[WLC_IOCTL_MEDLEN];

        snprintf(osifname, sizeof(osifname), "wl%d", i);
        if (wl_iovar_get(osifname, "cap", (void *)buf, sizeof(buf)) ||
            strstr(buf, " mlo ") == NULL) {
            mlo_config[i] = -1;
        }

        if (mlo_config[i] == -1)
            continue;
        if (mlo_config[i] == 0)
            mlo_MAP = i;
        mlo_radio_cnt++;
        mlo_radio_map |= 1 << i;
    }
    mlo_init_map = 0;
    memset(mld_vapidx, -1, sizeof(mld_vapidx));
    for (i = 0; i < MAX_VAP; i++) {
        _vap_mld_unit[i] = UNDEFINED_MLD_ID;
    }
    wifi_hal_info_print("### %s: wl_mlo_config=[%s] MAP=%d radio_cnt %d radio_map %d init_map %d ###\n",
         __func__, value, mlo_MAP, mlo_radio_cnt, mlo_radio_map, mlo_init_map);

    return mlo_radio_cnt;
}

int platform_mlo_up(void)
{
    int rc = 0;
    char cmd[BUFLEN_256] = { 0 };

    snprintf(cmd, sizeof(cmd), "wl -i wl%d mlo_up", mlo_MAP);
    rc = system(cmd);
    wifi_hal_info_print("### %s: cmd=[%s] rc=%d ###\n", __func__, cmd, rc);
    return rc;
}

/*
 * Bring all BSSes up per mld_unit.
 */
void platform_mld_up(int mld_unit, bool up)
{
    int i, vapidx, nlinks = 0;
    char interface_name[8];

    for (i = 0; i < MAX_MLO_RADIOS; i++) {
        vapidx = mld_vapidx[mld_unit][i];
        if (vapidx >= 0 && _vap_enable[vapidx])
            nlinks++;
    }
    if (nlinks < 2) {
        wifi_hal_info_print("### %s: mld %d nlinks %d, skip ###\n", __func__, mld_unit, nlinks);
        return;
    }
    for (i = 0; i < MAX_MLO_RADIOS; i++) {
        vapidx = mld_vapidx[mld_unit][i];
        if (vapidx < 0 || !_vap_enable[vapidx])
            continue;

        get_ifname(vapidx, interface_name);
        wifi_hal_info_print("### %s: %s calling mld platform_bss_up(vap_index:%d, up:%d) ###\n", __func__,
            interface_name, vapidx, up);
        platform_bss_up(vapidx, up);
    }
}

/*
 * Update the mld_vapidx[][] array
 */
void platform_mld_update(wifi_vap_info_t *vap)
{
    int i, mld_unit = UNDEFINED_MLD_ID, vapidx = -1;
    wifi_mld_common_info_t *mld = NULL;

    if (vap == NULL) {
        wifi_hal_error_print("### %s: NULL vap ###\n", __func__);
        return;
    }
    if (vap->vap_mode == wifi_vap_mode_ap) {
        mld = &vap->u.bss_info.mld_info.common_info;
    } else if (vap->vap_mode == wifi_vap_mode_sta) {
        mld = &vap->u.sta_info.mld_info.common_info;
    } else {
        wifi_hal_error_print("### %s: vap_index=%d mode=%d not AP/STA, skip ###\n",
            __func__, vap->vap_index, vap->vap_mode);
        return;
    }

    wifi_hal_info_print("### %s: %s radio=%d vap_index=%d mld: enable=%d unit=%d linkid=%d ###\n",
        __func__, vap->vap_name, vap->radio_index, vap->vap_index, mld->mld_enable, mld->mld_id, mld->mld_link_id);

    if (mld->mld_enable && mld->mld_id < MLD_UNIT_COUNT) {
        mld_unit = mld->mld_id;
        vapidx = mld_vapidx[mld_unit][vap->radio_index];
        if (vapidx != vap->vap_index) {
            wifi_hal_info_print("### %s: mld%d[%d] vap_index changes from %d to %d ###\n", __func__,
                mld_unit, vap->radio_index, vapidx, vap->vap_index);
            mld_vapidx[mld_unit][vap->radio_index] = vap->vap_index;
            _vap_mld_unit[vap->vap_index] = mld_unit;
        }
    } else {
        /* Clean up the vap_index of this radio */
        for (i = 0; i < MLD_UNIT_COUNT; i++) {
            if (mld_vapidx[i][vap->radio_index] == vap->vap_index) {
                mld_vapidx[i][vap->radio_index] = -1;
                _vap_mld_unit[vap->vap_index] = UNDEFINED_MLD_ID;
                break;
            }
        }
    }
}

#if 0
/* DISABLED: Logic moved to nl80211_drv_mlo_msg() called from start_bss(). 
 * Remove post Oct 2026 if revert wont happen. */
/*
 * Send SET_MLD subcommand with RDK_VENDOR_ATTR_MLD_CONFIG_APPLY
 */
int nl80211_send_mld_apply(wifi_interface_info_t *interface)
{
    int ret = 0;
    struct nl_msg *msg_mlo;
    struct nlattr *nlattr_vendor;

    if (interface == NULL) {
    /* Any interface can be used to send MLD_CONFIG_APPLY */
	interface = get_interface_by_vap_index(0);
    }
    if (interface == NULL) {
        wifi_hal_info_print("### %s: NULL interface ###\n", __func__);
        return -1;
    }
    wifi_hal_info_print("### %s: mlo_init_map=%d mlo_radio_map=%d on %s ###\n",
        __func__, mlo_init_map, mlo_radio_map, interface->name);

    /*
     * message format
     *
     * NL80211_ATTR_VENDOR_DATA
     * RDK_VENDOR_ATTR_MLD_CONFIG_APPLY
     */
    if ((msg_mlo = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
             RDK_VENDOR_NL80211_SUBCMD_SET_MLD)) == NULL ||
        (nlattr_vendor = nla_nest_start(msg_mlo, NL80211_ATTR_VENDOR_DATA)) == NULL ||
        nla_put_u8(msg_mlo, RDK_VENDOR_ATTR_MLD_CONFIG_APPLY, 1) < 0) {
        wifi_hal_error_print("### %s: Failed to create NL command ###\n", __func__);
        nlmsg_free(msg_mlo);
        return -1;
    }
    nla_nest_end(msg_mlo, nlattr_vendor);
    ret = nl80211_send_and_recv(msg_mlo, NULL, &g_wifi_hal, NULL, NULL);

    wifi_hal_info_print("### %s: ret=%d ###\n", __func__, ret);
    return ret;
}
#endif

/*
 * Send SET_MLD subcommand with RDK_VENDOR_ATTR_MLD_ENABLE = false
 */
int nl80211_send_mld_vap_disable(wifi_interface_info_t *interface)
{
    int ret = 0;
    struct nl_msg *msg_mlo;
    struct nlattr *nlattr_vendor;
    unsigned char mld_enable = 0;

    if (interface == NULL) {
        wifi_hal_info_print("### %s: NULL interface ###\n", __func__);
        return -1;
    }
    wifi_hal_info_print("### %s: mlo_init_map=%d mlo_radio_map=%d on %s ###\n",
        __func__, mlo_init_map, mlo_radio_map, interface->name);

    /*
     * message format
     *
     * NL80211_ATTR_VENDOR_DATA
     * RDK_VENDOR_ATTR_MLD_CONFIG_APPLY
     */
    if ((msg_mlo = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
             RDK_VENDOR_NL80211_SUBCMD_SET_MLD)) == NULL ||
        (nlattr_vendor = nla_nest_start(msg_mlo, NL80211_ATTR_VENDOR_DATA)) == NULL ||
        nla_put_u8(msg_mlo, RDK_VENDOR_ATTR_MLD_ENABLE, mld_enable) < 0 ||
        nla_put_u8(msg_mlo, RDK_VENDOR_ATTR_MLD_CONFIG_APPLY, 1) < 0) {
        wifi_hal_error_print("### %s: Failed to create NL command ###\n", __func__);
        nlmsg_free(msg_mlo);
        return -1;
    }
    nla_nest_end(msg_mlo, nlattr_vendor);
    ret = nl80211_send_and_recv(msg_mlo, NULL, &g_wifi_hal, NULL, NULL);

    wifi_hal_info_print("### %s: ret=%d ###\n", __func__, ret);
    return ret;
}

static void update_mld_enable(int radio_index, int vap_index, bool vap_enabled)
{
    int is_mlo = FALSE;
    int mld_unit = UNDEFINED_MLD_ID;
    int k;

    for (k = 0; k < MLD_UNIT_COUNT; k++) {
        if (mld_vapidx[k][radio_index] == vap_index) {
            is_mlo = TRUE;
            mld_unit = k;
            break;
        }
    }
    if (is_mlo) {
        if (vap_enabled == FALSE) {
            /* Check all other MLD BSSes, override if any _vap_enable is true */
            for (k = 0; k < MAX_MLO_RADIOS; k++) {
                if (k == radio_index)
                    continue;
                vap_index = mld_vapidx[mld_unit][k];
                if (vap_index >= 0 && _vap_enable[vap_index]) {
                    vap_enabled = TRUE;
                    break;
                }
            }
        }
        _mld_enable[mld_unit] = vap_enabled;
    }
}
/*
 * Update the _vap_enable[] and restore bss up/dn states per vap_map.
 *
 * When a radio participates in MLO, wl down will bring other participating radios down.
 * When a BSS is in an MLD, wl bss down will bring other BSSes of the same MLD down.
 * So the kernel modules cannot read & restore the current radio/BSS states.
 * This function will bring the BSSes up/down according to the _vap_enable[].
 */
static bool vap_maps_contain(const wifi_vap_info_map_t *vap_map, int vap_maps_count,
    unsigned int vap_index)
{
    int i;
    unsigned int j;

    for (i = 0; (vap_map != NULL) && (i < vap_maps_count); i++) {
        if (vap_map[i].num_vaps == 0) {
            break;
        }
        for (j = 0; j < vap_map[i].num_vaps; j++) {
            if (vap_map[i].vap_array[j].vap_index == vap_index) {
                return true;
            }
        }
    }
    return false;
}

static int platform_vap_enable_update(wifi_vap_info_map_t *vap_map, int vap_maps_count,
    int target_radio_index, const wifi_radio_operationParam_t *target_oper_param)
{
    int i, j, k, radio_index, vap_index, vap_enabled, radio_enabled, ret = 0;
    wifi_interface_info_t *interface;

    if (vap_map != NULL) {
        for (i = 0; i < vap_maps_count; i++) {
            if (vap_map[i].num_vaps == 0)
                break;
            for (j = 0; j < vap_map[i].num_vaps; j++) {
                vap_index = vap_map[i].vap_array[j].vap_index;
                radio_index = vap_map[i].vap_array[j].radio_index;
                if (radio_index >= MAX_NUM_RADIOS || vap_index >= MAX_VAP) {
                    wifi_hal_error_print("### %s: invalid radio %d vap %d) ###\n", __func__,
                        radio_index, vap_index);
                    return -2;
                }
                interface = get_interface_by_vap_index(vap_index);
                if (interface == NULL) {
                    wifi_hal_error_print("### %s: vap_idx=%d interface is NULL, skip ###\n", __func__, vap_index);
                    continue;
                }
                radio_enabled = platform_is_radio_enabled(radio_index);
                vap_enabled = platform_is_vap_enabled(&vap_map[i].vap_array[j]);
                vap_enabled = vap_enabled && radio_enabled && interface->bss_started;
                _vap_enable[vap_index] = vap_enabled;
                update_mld_enable(radio_index, vap_index, vap_enabled);
            } /*for vap_map[radio_index].vap_array[vap_index]*/
        } /* for each vap_map[radio_index] */
    } /* vap_map != NULL */
    else {
        if (target_oper_param != NULL) {
            for (i = 0; i < MAX_VAP; i++) {
                interface = get_interface_by_vap_index(i);
                if (interface == NULL) {
                    wifi_hal_error_print("### %s: vap_idx=%d interface is NULL, skip ###\n", __func__, i);
                    continue;
                }
                if (interface->vap_info.radio_index == target_radio_index) {
                    vap_enabled = platform_is_vap_enabled(&interface->vap_info);
                    radio_enabled = target_oper_param->enable;
                    vap_enabled = vap_enabled && radio_enabled && interface->bss_started;
                    _vap_enable[i] = vap_enabled;
                    update_mld_enable(target_radio_index, i, vap_enabled);
                }
            }
        } else {
            wifi_hal_error_print("### %s: target_oper_param=NULL ###\n", __func__);
        }
    }
    /* Bring up all non-MLO BSSes */
    for (i = 0; i < MAX_VAP; i++) {
        if (_vap_enable[i] && (_vap_mld_unit[i] == UNDEFINED_MLD_ID)) {
            wifi_hal_info_print("### %s: calling non MLO platform_bss_up(vap_idx:%d, en:%d) ###\n",
                __func__, i, _vap_enable[i]);
            if (platform_bss_up(i, _vap_enable[i]) != RETURN_OK) {
                interface = get_interface_by_vap_index(i);
                if (interface != NULL &&
                    wifi_hal_is_repurposed_private_2g(&interface->vap_info) &&
                    vap_maps_contain(vap_map, vap_maps_count, i)) {
                    wifi_hal_error_print("%s:%d: vap index:%d BSS did not come up\n", __func__,
                        __LINE__, i);
                    ret = RETURN_ERR;
                }
            }
        }
    }

    /* Bring up all MLDs */
    for (k = 0; k < MLD_UNIT_COUNT; k++) {
        if (_mld_enable[k] == FALSE)
            continue;
        wifi_hal_info_print("### %s: calling platform_mld_up(mld_unit:%d, en:%d) ###\n",
            __func__, k, _mld_enable[k]);
        platform_mld_up(k, _mld_enable[k]);
    }
    return ret;
}

void platform_mlo_post_init(void)
{
    wifi_hal_info_print("### %s: mlo_init_map=%d mlo_radio_map=%d ###\n", __func__, mlo_init_map,
        mlo_radio_map);
    platform_radio_up(-1, TRUE); /* Bring all radios up */
    if (mlo_init_map != mlo_radio_map) {
        return;
    }
    platform_mlo_up();
}

/* apsta iovar is per-radio, not per-BSS */
static int platform_set_apsta(wifi_radio_index_t index, bool enable)
{
    int apsta_enable = enable ? 1 : 0;
    char osifname[IFNAMSIZ] = { 0 };

    snprintf(osifname, sizeof(osifname), "wl%d", index);
    if (wl_iovar_set(osifname, "apsta", &apsta_enable, sizeof(apsta_enable)) < 0) {
        wifi_hal_error_print("%s: failed to set apsta %d for %s, err: %d (%s)\n", __func__,
            apsta_enable, osifname, errno, strerror(errno));
        return -1;
    }
    return 0;
}

#endif /* MLO_ENAB */

int platform_pre_init()
{
    wifi_hal_dbg_print("%s:%d \r\n", __func__, __LINE__);

    system("sysevent set multinet-up 13");
    system("sysevent set multinet-up 14");
    wifi_hal_info_print("sysevent sent to start mesh bridges\r\n");

//    nvram_set("wl0_bw_cap", "3");
    /* registering the dummy callbacks to receive the events in plume */
    wifi_newApAssociatedDevice_callback_register(sta_associated);
    wifi_apDeAuthEvent_callback_register(sta_deauthenticated);
    wifi_apDisassociatedDevice_callback_register(sta_disassociated);
#if 0
    system("wl -i wl0.1 nmode_protection_override 0");
    system("wl -i wl1.1 nmode_protection_override 0");
    system("wl -i wl0.1 protection_control 0");
    system("wl -i wl1.1 protection_control 0");
    system("wl -i wl0.1 gmode_protection_control 0");
    system("wl -i wl1.1 gmode_protection_control 0");
    wifi_hal_dbg_print("%s:%d: wifi param set success\r\n", __func__, __LINE__);
#endif

#if defined(MLO_ENAB)
    /* Start the init process */
    _platform_init_done = FALSE;

    platform_radio_up(-1, FALSE); /* Bring all radios down */

    for(int radio_idx = 0; radio_idx < MAX_NUM_RADIOS; radio_idx++) {
	    platform_set_apsta(radio_idx, true);
    }

    platform_mlo_init();
#endif /* MLO_ENAB */
    return 0;
}


static int set_dfs_mode(int radio_index, int enable)
{
    char radio_dev[IFNAMSIZ];
    int val;

    snprintf(radio_dev, sizeof(radio_dev), "wl%d", radio_index);

    if (wl_ioctl(radio_dev, WLC_DOWN, NULL, 0) < 0) {
        wifi_hal_error_print("%s:%d failed to set radio down for %s, err: %d (%s)\n", __func__,
            __LINE__, radio_dev, errno, strerror(errno));
        return -1;
    }

    if (enable == 0) {
        val = 0;
        if (wl_ioctl(radio_dev, WLC_SET_RADAR, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set radar to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }

        if (wl_ioctl(radio_dev, WLC_SET_SPECT_MANAGMENT, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set spect mgt to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }

        val = 1;
        if (wl_ioctl(radio_dev, WLC_SET_REGULATORY, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set regulatory to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }
    } else {
        val = 1;
        if (wl_ioctl(radio_dev, WLC_SET_RADAR, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set radar to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }

        val = 0;
        if (wl_ioctl(radio_dev, WLC_SET_REGULATORY, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set regulatory to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }

        val = 1;
        if (wl_ioctl(radio_dev, WLC_SET_SPECT_MANAGMENT, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d failed to set spect mgt to %d for %s, err: %d (%s)\n",
                __func__, __LINE__, val, radio_dev, errno, strerror(errno));
            return -1;
        }
    }

#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
    /* userspace selects new channel and configures CSA when radar detected */
    val = 1;
    if (wl_iovar_set(radio_dev, "dfs_auto_channel_change_disable", &val, sizeof(val)) < 0) {
        wifi_hal_error_print("%s:%d failed to set dfs_auto_channel_change_disable %d for %s, "
                             "err: %d (%s)\n",
            __func__, __LINE__, val, radio_dev, errno, strerror(errno));
        return -1;
    }
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */

#if defined(MLO_ENAB)
    if (platform_radio_up(radio_index, TRUE) < 0) {
        wifi_hal_error_print("%s:%d failed to set radio up for %s, err: %d (%s)\n", __func__,
            __LINE__, radio_dev, errno, strerror(errno));
        return -1;
    }
#else
    if (wl_ioctl(radio_dev, WLC_UP, NULL, 0) < 0) {
        wifi_hal_error_print("%s:%d failed to set radio up for %s, err: %d (%s)\n", __func__,
            __LINE__, radio_dev, errno, strerror(errno));
        return -1;
    }
#endif /* MLO_ENAB */
    return 0;
}

int platform_get_chanspec_list(unsigned int radioIndex, wifi_channelBandwidth_t bandwidth, const wifi_channels_list_t *chanlist, char* buff)
{
#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
    unsigned int bw = convert_channelBandwidth_to_bcmwifibandwidth(bandwidth);
    unsigned int band = convert_radioindex_to_bcmband(radioIndex);
    if(bw != UINT_MAX && band != UINT_MAX)
    {
        convert_from_channellist_to_chspeclist(bw,band,chanlist,buff);
    }
    else
    {
        return RETURN_ERR;
    }
#endif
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

char *generate_channel_weight_string(wifi_radio_index_t radio_index, int preferred_channel)
{
    const unsigned int *source_channels;
    unsigned int source_count;

    switch (radio_index) {
    case RADIO_INDEX_2G:
        source_channels = wifi_2g_channels;
        source_count = wifi_2g_channels_count;
        break;
    case RADIO_INDEX_5G:
        source_channels = wifi_5g_channels;
        source_count = wifi_5g_channels_count;
        break;
    case RADIO_INDEX_6G:
        source_channels = wifi_6g_channels;
        source_count = wifi_6g_channels_count;
        break;
    default:
        return NULL;
    }

    char *result = (char *)calloc(BUFLEN_512, sizeof(char));
    if (!result) {
        return NULL;
    }
    // Assign another pointer so that we don't lose context of the start of the string. Iterate with
    // ptr.
    char *ptr = result;
    for (unsigned int i = 0; i < source_count; i++) {
        unsigned int channel = source_channels[i];
        unsigned int weight = (channel == (unsigned int)preferred_channel) ?
            ACS_MAX_CHANNEL_WEIGHT :
            ACS_MIN_CHANNEL_WEIGHT;

        ptr += sprintf(ptr, "%u,%d,", channel, weight);
    }
    *--ptr = '\0';
    return result;
}

int platform_set_acs_exclusion_list(unsigned int radioIndex, char* str)
{
#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
    char excl_chan_string[20];
    snprintf(excl_chan_string,sizeof(excl_chan_string),"wl%u_acs_excl_chans",radioIndex);
    if(str != NULL)
    {
        set_string_nvram_param(excl_chan_string,str);
        nvram_commit();
    }
    else
    {
        nvram_unset(excl_chan_string);
        nvram_commit();
    }
#endif
    return RETURN_OK;
}

int platform_set_radio_pre_init(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    if (operationParam == NULL) {
        wifi_hal_dbg_print("%s:%d Invalid Argument \n", __FUNCTION__, __LINE__);
        return -1;
    }

    char temp_buff[BUF_SIZE];
    char param_name[NVRAM_NAME_SIZE];
    char cmd[BUFLEN_1024]; 
    wifi_radio_info_t *radio;
    bool is_radio_apply_required = false;

#if defined(ENABLED_EDPD) && defined(MLO_ENAB) && !defined(XER2_PORT)
    wifi_interface_info_t *interface;
    wifi_vap_info_t *vap;
    int nvram_changed = 0;
    wifi_mld_common_info_t *mld_conf;
    wifi_radio_info_t *radio_info;
#endif // MLO_ENAB && ENABLED_EDPD && !defined(XER2_PORT)

    radio = get_radio_by_rdk_index(index);
    if (radio == NULL) {
        wifi_hal_dbg_print("%s:%d:Could not find radio index:%d\n", __func__, __LINE__, index);
        return RETURN_ERR;
    }

#if defined(ENABLED_EDPD) && !defined(XER2_PORT)
    int ret = 0;
    if (operationParam->EcoPowerDown) {
        /* Enable eco mode feature and power control configurations. */
        ret = enable_echo_feature_and_power_control_configs();
        if (ret != RETURN_OK) {
            wifi_hal_error_print("%s:%d: Failed to enable EDPD ECO Mode feature\n", __func__, __LINE__);
        }

        //Enable ECO mode for radio
        ret = platform_set_ecomode_for_radio(index, true);
        if (ret != RETURN_OK) {
           wifi_hal_dbg_print("%s:%d: Failed to enable ECO mode for radio index:%d\n", __func__, __LINE__, index);
        }

#ifdef MLO_ENAB
        radio_info = get_radio_by_rdk_index(index);
        if (radio_info == NULL) {
            wifi_hal_error_print("%s:%d: radio for radio index:%d not found\n", __func__, __LINE__, index);
            return RETURN_ERR;
        }

        interface = get_private_vap_interface(radio_info);
        if (interface == NULL) {
            wifi_hal_error_print("%s:%d: unable to get private vap for radio index : %d\n",
                __func__, __LINE__, index);
            return RETURN_ERR;
        }

        vap = &interface->vap_info;

        nvram_update_wl_mlo_config(vap->radio_index, -1, &nvram_changed);

        if (nvram_changed & USER_NVRAM_CHANGED) {
            wifi_hal_info_print("%s:%d nvram was changed => nvram_commit()\n", __func__, __LINE__);
            nvram_commit();
        }

#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
		if (nvram_changed & KERNEL_NVRAM_CHANGED) {
			wifi_hal_info_print("%s:%d kernel nvram was changed => nvram_kcommit()\n", __func__, __LINE__);
			nvram_kcommit();
		}
#endif//(SCXF10_PORT) || defined(SCXER10_PORT)
#endif//MLO_ENAB

#ifdef _SR213_PRODUCT_REQ_
        //Disconnect the GPIO
        ret = platform_set_gpio_config_for_ecomode(index, true);
        if (ret != RETURN_OK) {
            wifi_hal_dbg_print("%s:%d: Failed to disconnect gpio for radio index:%d\n", __func__, __LINE__, index);
        }
#endif
    } else {
        /* Enable eco mode feature and power control configurations. */
        ret = enable_echo_feature_and_power_control_configs();
        if (ret != RETURN_OK) {
            wifi_hal_error_print("%s:%d: Failed to enable EDPD ECO Mode feature\n", __func__, __LINE__);
        }
#ifdef _SR213_PRODUCT_REQ_
        //Connect the GPIO
        ret = platform_set_gpio_config_for_ecomode(index, false);
        if (ret != RETURN_OK) {
            wifi_hal_dbg_print("%s:%d: Failed to connect gpio for radio index:%d\n", __func__, __LINE__, index);
        }
#endif

        //Disable ECO mode for radio
        ret = platform_set_ecomode_for_radio(index, false);
        if (ret != RETURN_OK) {
            wifi_hal_dbg_print("%s:%d: Failed to disable ECO mode for radio index:%d\n", __func__, __LINE__, index);
        }

#ifdef MLO_ENAB
        if (_platform_init_done) {
            radio_info = get_radio_by_rdk_index(index);
            if (radio_info == NULL) {
                wifi_hal_error_print("%s:%d: radio for radio index:%d not found\n", __func__, __LINE__, index);
                return RETURN_ERR;
            }

            interface = get_private_vap_interface(radio_info);
            if (interface == NULL) {
                wifi_hal_error_print("%s:%d: unable to get private vap for radio index : %d\n", __func__, __LINE__, index);
                return RETURN_ERR;
            }

            vap = &interface->vap_info;

            mld_conf = &vap->u.bss_info.mld_info.common_info;

            nvram_update_wl_mlo_config(vap->radio_index,
                    mld_conf->mld_link_id < MAX_NUM_MLD_LINKS ? mld_conf->mld_link_id : -1, &nvram_changed);

			if (nvram_changed & USER_NVRAM_CHANGED) {
				wifi_hal_info_print("%s:%d nvram was changed => nvram_commit()\n", __func__, __LINE__);
				nvram_commit();
			}
#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
			if (nvram_changed & KERNEL_NVRAM_CHANGED) {
				wifi_hal_info_print("%s:%d kernel nvram was changed => nvram_kcommit()\n", __func__, __LINE__);
				nvram_kcommit();
			}
#endif//(SCXF10_PORT) || defined(SCXER10_PORT)
		}
#endif //MLO_ENAB
    }
#endif // defined(ENABLED_EDPD) && !defined(XER2_PORT)

#if defined(XER2_PORT) && defined(ENABLED_EDPD)
    // Set FEM GPIO according to EcoPowerDown status
    // EcoPowerDown == true means power down the radio, set GPIO LOW
    // EcoPowerDown == false means power up the radio, set GPIO HIGH

    if (platform_set_gpio_config_for_ecomode_xer2(index, operationParam->EcoPowerDown) !=
        RETURN_OK) {
        wifi_hal_error_print("%s:%d Failed to set ecomode : %d for radio index : %d\n", __func__,
            __LINE__, operationParam->EcoPowerDown, index);
        return RETURN_ERR;
    }

#endif // defined(XER2_PORT) && defined (ENABLED_EDPD)

    if (radio->radio_presence == false) {
        wifi_hal_dbg_print("%s:%d Skip this radio %d. This is in sleeping mode\n", __FUNCTION__, __LINE__, index);
        return 0;
    }

    if (radio->oper_param.transmitPower != operationParam->transmitPower) {
        if (wifi_setRadioTransmitPower(index, operationParam->transmitPower) != RETURN_OK)  {
            wifi_hal_error_print("%s:%d: Failed to set transmitpower : %d for radio index:%d\n",
                    __func__, __LINE__, operationParam->transmitPower, index);
            return RETURN_ERR;
        }
        is_radio_apply_required = true;
    }

    if (radio->oper_param.countryCode != operationParam->countryCode) {
        memset(temp_buff, 0 ,sizeof(temp_buff));
        get_coutry_str_from_code(operationParam->countryCode, temp_buff);
        if (wifi_setRadioCountryCode(index, temp_buff) != RETURN_OK) {
            wifi_hal_error_print("%s:%d Failure in setting country code as %s in radio index %d\n", __FUNCTION__, __LINE__, temp_buff, index);
            return -1;
        }
        is_radio_apply_required = true;
    }

    if (is_radio_apply_required == true) {
        if (wifi_applyRadioSettings(index) != RETURN_OK) {
            wifi_hal_error_print("%s:%d Failure in applying Radio settings in radio index %d\n", __FUNCTION__, __LINE__, index);
            return -1;
        }
    }


    if (radio->oper_param.countryCode != operationParam->countryCode) {
        //Updating nvram param for country code
        memset(param_name, 0 ,sizeof(param_name));
        sprintf(param_name, "wl%d_country_code", index);
        set_string_nvram_param(param_name, temp_buff);
    }

    if (radio->oper_param.autoChannelEnabled != operationParam->autoChannelEnabled) {
        memset(cmd, 0 ,sizeof(cmd));
        if (operationParam->autoChannelEnabled == true) {
            /* Set acsd2 autochannel select mode */
            wifi_hal_dbg_print("%s():%d Enabling autoChannel in radio index %d\n", __FUNCTION__, __LINE__, index);
            sprintf(cmd, "acs_cli2 -i wl%d mode 2 &", index);
            system(cmd);

            memset(cmd, 0 ,sizeof(cmd));
            sprintf(cmd, "wl%d_acs_excl_chans", index);
            char chanbuff[ACS_MAX_VECTOR_LEN];
	        memset(chanbuff,0,sizeof(chanbuff));
	        char *buff = nvram_get(cmd);
            if(buff != NULL && (strcmp(buff,"") != 0))
            {
                sprintf(chanbuff, "acs_cli2 -i wl%d set acs_excl_chans %s &", index, buff);
                system(chanbuff);
            }

            memset(cmd, 0, sizeof(cmd));
            sprintf(cmd, "wl%d_acs_channel_weights", index);
            char *weight_string = generate_channel_weight_string(index, operationParam->channel);
            if (weight_string != NULL) {
                set_string_nvram_param(cmd, weight_string);
                sprintf(cmd, "acs_cli2 -i wl%d set acs_channel_weights %s &", index, weight_string);
                free(weight_string);
                system(cmd);
            }

            /* Run acsd2 autochannel */
            memset(cmd, 0 ,sizeof(cmd));
            sprintf(cmd, "acs_cli2 -i wl%d autochannel &", index);
            system(cmd);
        }
        else {
            /* Set acsd2 disabled mode */
            wifi_hal_dbg_print("%s():%d Disabling autoChannel in radio index %d\n", __FUNCTION__, __LINE__, index);
            sprintf(cmd, "acs_cli2 -i wl%d mode 0 &", index);
            system(cmd);
        }
    }

    snprintf(param_name, sizeof(param_name), "wl%d_reg_mode", index);
    if (operationParam->DfsEnabled) {
        set_string_nvram_param(param_name, "h");
    } else {
        set_string_nvram_param(param_name, "d");
    }

    if (radio->oper_param.DfsEnabled != operationParam->DfsEnabled) {
        /* sometimes spectrum management is not enabled by nvram */
        set_dfs_mode(index, operationParam->DfsEnabled);
    }

#if defined(CONFIG_IEEE80211BE)
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
    platform_set_eht(index, (operationParam->variant & WIFI_80211_VARIANT_BE) ? true : false);
#elif defined(XB10_PORT)
    int eht_enab = (operationParam->variant & WIFI_80211_VARIANT_BE) ? 1 : 0;
    bool is_eht_enab_changed = false;

    if (_platform_init_done) {
        int old_eht_enab = (radio->oper_param.variant & WIFI_80211_VARIANT_BE) ? 1 : 0;
        is_eht_enab_changed = eht_enab != old_eht_enab;
    }
    if (_platform_init_done && is_eht_enab_changed)
        platform_radio_up(index, FALSE);
    if (!_platform_init_done || is_eht_enab_changed) {
        char interface_name[8];
        char *op_standards_str = NULL;

        snprintf(interface_name, sizeof(interface_name), "wl%d", index);
        snprintf(param_name, sizeof(param_name), "%s_oper_stands", interface_name);
        op_standards_str = nvram_get(param_name);
        wifi_hal_dbg_print("### %s: radio=%d eht_enab=%d %s=%s ###\n", __FUNCTION__, index,
            eht_enab, param_name, op_standards_str ? op_standards_str : "null");

        sprintf(cmd, "wl -i %s eht enab %d", interface_name, eht_enab);
        system(cmd);
    }
    if (_platform_init_done && is_eht_enab_changed)
        platform_radio_up(index, TRUE);
#endif
#endif

    return 0;
}

int platform_post_init(wifi_vap_info_map_t *vap_map)
{
    int i, index;
    char param_name[NVRAM_NAME_SIZE];
    char interface_name[8];

#if defined(MLO_ENAB)
    platform_mlo_post_init();
    platform_vap_enable_update(vap_map, g_wifi_hal.num_radios, -1, NULL); /* Bring all VAPs up, including MLDs */
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
    /* All links are up now; regenerate every VAP's beacon so RNR and other management frames are
     * complete. */
    pthread_mutex_lock(&g_wifi_hal.hapd_lock);
    wifi_hal_update_beacons(NULL);
    pthread_mutex_unlock(&g_wifi_hal.hapd_lock);
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */
    _platform_init_done = TRUE;
#endif /* MLO_ENAB */

    memset(param_name, 0 ,sizeof(param_name));
    memset(interface_name, 0, sizeof(interface_name));

    wifi_hal_info_print("%s:%d: start_wifi_apps\n", __func__, __LINE__);
    system("wifi_setup.sh start_wifi_apps");

    wifi_hal_dbg_print("%s:%d: add wifi interfaces to flow manager\r\n", __func__, __LINE__);
    system("wifi_setup.sh add_ifaces_to_flowmgr");

    if (system("killall -q -9 acsd2 2>/dev/null")) {
        wifi_hal_info_print("%s: system kill acsd2 failed\n", __FUNCTION__);
    }

    if (system("acsd2")) {
        wifi_hal_info_print("%s: system acsd2 failed\n", __FUNCTION__);
    }

#if defined(WLDM_21_2)
    wlcsm_nvram_set("acsd2_started", "1");
#else
    nvram_set("acsd2_started", "1");
#endif // defined(WLDM_21_2)

    wifi_hal_info_print("%s:%d: acsd2_started\r\n", __func__, __LINE__);

    //set runtime configs using wl command.
    set_wl_runtime_configs(vap_map);

    wifi_hal_dbg_print("%s:%d: wifi param set success\r\n", __func__, __LINE__);

    if (vap_map != NULL) {
        for(i = 0; i < g_wifi_hal.num_radios; i++) {
            if (vap_map != NULL) {
                for (index = 0; index < vap_map->num_vaps; index++) {
                    memset(param_name, 0 ,sizeof(param_name));
                    memset(interface_name, 0, sizeof(interface_name));
#if defined(NEWPLATFORM_PORT) || defined(_SR213_PRODUCT_REQ_)
                    get_interface_name_from_vap_index(vap_map->vap_array[index].vap_index, interface_name);
#else
                    get_ccspwifiagent_interface_name_from_vap_index(vap_map->vap_array[index].vap_index, interface_name);
#endif
                    if (vap_map->vap_array[index].vap_mode == wifi_vap_mode_ap) {
                        prepare_param_name(param_name, interface_name, "_bss_maxassoc");
                        set_decimal_nvram_param(param_name, vap_map->vap_array[index].u.bss_info.bssMaxSta);
                        wifi_hal_dbg_print("%s:%d: nvram param name:%s vap_bssMaxSta:%d\r\n", __func__, __LINE__, param_name, vap_map->vap_array[index].u.bss_info.bssMaxSta);
                    }
                }
                vap_map++;
            } else {
                wifi_hal_error_print("%s:%d: vap_map NULL for radio_index:%d\r\n", __func__, __LINE__, i);
            }
        }
    }

    return 0;
}

int nvram_get_radio_enable_status(bool *radio_enable, int radio_index)
{
    char nvram_name[NVRAM_NAME_SIZE];

    snprintf(nvram_name, sizeof(nvram_name), "wl%d_radio", radio_index);
#if defined(WLDM_21_2)
    char *enable = wlcsm_nvram_get(nvram_name);
#else
    char *enable = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)

    *radio_enable = (!enable || *enable == '0') ? FALSE : TRUE;
    wifi_hal_info_print("%s:%d: nvram name:%s, radio enable status:%d for radio index:%d \r\n", __func__, __LINE__, nvram_name, *radio_enable, radio_index);

    return 0;
}


int nvram_get_vap_enable_status(bool *vap_enable, int vap_index)
{
    char interface_name[10];
    char nvram_name[NVRAM_NAME_SIZE];

    memset(interface_name, 0, sizeof(interface_name));
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, interface_name);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, interface_name);
#endif

    snprintf(nvram_name, sizeof(nvram_name), "%s_vap_enabled", interface_name);
#if defined(WLDM_21_2)
    char *enable = wlcsm_nvram_get(nvram_name);
#else
    char *enable = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)

    *vap_enable = (!enable || *enable == '0') ? FALSE : TRUE;
    wifi_hal_dbg_print("%s:%d: vap enable status:%d for vap index:%d \r\n", __func__, __LINE__, *vap_enable, vap_index);

    return 0;
}

int nvram_get_current_security_mode(wifi_security_modes_t *security_mode,int vap_index)
{
    char nvram_name[NVRAM_NAME_SIZE];
    char interface_name[8];
    char *sec_mode_str, *mfp_str;
    wifi_security_modes_t current_security_mode;

    memset(interface_name, 0, sizeof(interface_name));
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, interface_name);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, interface_name);
#endif

    snprintf(nvram_name, sizeof(nvram_name), "%s_akm", interface_name);
#if defined(WLDM_21_2)
    sec_mode_str = wlcsm_nvram_get(nvram_name);
#else
    sec_mode_str = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (sec_mode_str == NULL) {
        wifi_hal_error_print("%s:%d nvram sec_mode value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    snprintf(nvram_name, sizeof(nvram_name), "%s_mfp", interface_name);
#if defined(WLDM_21_2)
    mfp_str = wlcsm_nvram_get(nvram_name);
#else
    mfp_str = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (mfp_str == NULL) {
        wifi_hal_error_print("%s:%d nvram mfp value is NULL\r\n", __func__, __LINE__);
        return -1;
    }

    if (get_security_mode_int_from_str(sec_mode_str,mfp_str, &current_security_mode) == 0) {
        *security_mode = current_security_mode;
        return 0;
    }

    return -1;
}

int nvram_get_default_password(char *l_password, int vap_index)
{
    char nvram_name[NVRAM_NAME_SIZE];
    char interface_name[8];
    int len;
    char *key_passphrase;

    memset(interface_name, 0, sizeof(interface_name));
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, interface_name);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, interface_name);
#endif
    snprintf(nvram_name, sizeof(nvram_name), "%s_wpa_psk", interface_name);
#if defined(WLDM_21_2)
    key_passphrase = wlcsm_nvram_get(nvram_name);
#else
    key_passphrase = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)

    if (key_passphrase == NULL) {
        wifi_hal_error_print("%s:%d nvram key_passphrase value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    len = strlen(key_passphrase);
    if (len < 8 || len > 63) {
        wifi_hal_error_print("%s:%d invalid wpa passphrase length [%d], expected length is [8..63]\r\n", __func__, __LINE__, len);
        return -1;
    }
    strncpy(l_password, key_passphrase, (len + 1));
    return 0;
}

int nvram_get_default_xhs_password(char *l_password, int vap_index)
{
    char nvram_name[NVRAM_NAME_SIZE];
    int len;
    char *key_passphrase;

    snprintf(nvram_name, sizeof(nvram_name), "xhs_wpa_psk");
#if defined(WLDM_21_2)
    key_passphrase = wlcsm_nvram_get(nvram_name);
#else
    key_passphrase = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)

    if (key_passphrase == NULL) {
        wifi_hal_error_print("%s:%d nvram key_passphrase value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    len = strlen(key_passphrase);
    if (len < 8 || len > 63) {
        wifi_hal_error_print("%s:%d invalid wpa passphrase length [%d], expected length is [8..63]\r\n", __func__, __LINE__, len);
        return -1;
    }
    strncpy(l_password, key_passphrase, (len + 1));
    return 0;
}

int platform_get_keypassphrase_default(char *password, int vap_index)
{
    char value[BUFFER_LENGTH_WIFIDB] = {0};
    FILE *fp = NULL;

    if(is_wifi_hal_vap_private(vap_index)) {
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
        fp = popen("grep \"WIFIPASSWORD=\" /tmp/serial.txt | cut -d '=' -f 2 | tr -d '\r\n'","r");
#else
        fp = popen("grep \"Default WIFI Password:\" /tmp/factory_nvram.data | cut -d ':' -f2 | cut -d ' ' -f2","r");
#endif
        if(fp != NULL) {
            while (fgets(value, sizeof(value), fp) != NULL){
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
                strncpy(password,value,strlen(value));
#else
                strncpy(password,value,strlen(value)-1);
#endif
            }
            pclose(fp);
            return 0;
        }
    } else if(is_wifi_hal_vap_xhs(vap_index)) {
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
        return nvram_get_default_xhs_password(password, vap_index);
#else
        return nvram_get_default_password(password, vap_index);
#endif
    } else {
        return nvram_get_default_password(password, vap_index);
    }
    return -1;
}
int platform_get_radius_key_default(char *radius_key)
{
    char nvram_name[NVRAM_NAME_SIZE];
    char *key;

    snprintf(nvram_name, sizeof(nvram_name), "default_radius_key");
#if defined(WLDM_21_2)
    key = wlcsm_nvram_get(nvram_name);
#else
    key = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (key == NULL) {
        wifi_hal_error_print("%s:%d default_radius_key value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    else {
        strncpy(radius_key, key, (strlen(key) + 1));
    }
    return 0;
}

#if !defined(SKYSR300_PORT) && !defined(SKYSR213_PORT)
static int file_exists(const char *filename) {
    struct stat buffer;
    return (stat(filename, &buffer) == 0);
}
#endif

int platform_get_ssid_default(char *ssid, int vap_index){
    char value[BUFFER_LENGTH_WIFIDB] = {0};
    FILE *fp = NULL;

    if(is_wifi_hal_vap_private(vap_index)) {

#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
        fp = popen("grep \"FACTORYSSID=\" /tmp/serial.txt | cut -d '=' -f2 | tr -d '\r\n'","r");
#else
        if (file_exists("/tmp/factory_nvram.data")) {
        fp = popen("grep \"Default 2.4 GHz SSID:\" /tmp/factory_nvram.data | cut -d ':' -f2 | cut -d ' ' -f2","r");
        } else {
            return nvram_get_current_ssid(ssid, vap_index);
        }
#endif

        if(fp != NULL) {
            while (fgets(value, sizeof(value), fp) != NULL){
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
                strncpy(ssid,value,strlen(value));
#else
                strncpy(ssid,value,strlen(value)-1);
#endif
            }
            pclose(fp);
            return 0;
        }
    } else if(is_wifi_hal_vap_xhs(vap_index)) {
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
        return nvram_get_default_xhs_ssid(ssid, vap_index);
#else
        return nvram_get_current_ssid(ssid, vap_index);
#endif
    } else {
        return nvram_get_current_ssid(ssid, vap_index);
    }
    return -1;
}

int platform_get_wps_pin_default(char *pin)
{
    char value[BUFFER_LENGTH_WIFIDB] = {0};
    FILE *fp = NULL;
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
    fp = popen("grep \"WPSPIN=\" /tmp/serial.txt | cut -d '=' -f2 | tr -d '\r\n'","r");
#else
    fp = popen("grep \"Default WPS Pin:\" /tmp/factory_nvram.data | cut -d ':' -f2 | cut -d ' ' -f2","r");
#endif
    if(fp != NULL) {
        while (fgets(value, sizeof(value), fp) != NULL) {
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
            strncpy(pin,value,strlen(value));
#else
            strncpy(pin,value,strlen(value)-1);
#endif
        }
        pclose(fp);
        return 0;
    }
    return -1;
}

int platform_wps_event(wifi_wps_event_t data)
{
    switch(data.event) {
        case WPS_EV_PBC_ACTIVE:
        case WPS_EV_PIN_ACTIVE:
#if defined(_SR213_PRODUCT_REQ_) && defined(FEATURE_RDKB_LED_MANAGER)
            // set led to blinking blue
            system("sysevent set led_event rdkb_wps_start");
            wifi_hal_dbg_print("%s:%d set wps led color to blinking blue \r\n", __func__, __LINE__);
#else
            // set wps led color to blue
            system("led_wps_active 1");
            wifi_hal_dbg_print("%s:%d set wps led color to blue\r\n", __func__, __LINE__);
#endif // defined(_SR213_PRODUCT_REQ_) && defined(FEATURE_RDKB_LED_MANAGER)
            break;

        case WPS_EV_SUCCESS:
        case WPS_EV_PBC_TIMEOUT:
        case WPS_EV_PIN_TIMEOUT:
        case WPS_EV_PIN_DISABLE:
        case WPS_EV_PBC_DISABLE:
#if defined(_SR213_PRODUCT_REQ_) && defined(FEATURE_RDKB_LED_MANAGER)
            system("sysevent set led_event rdkb_wps_stop");
            wifi_hal_dbg_print("%s:%d set wps led color to solid white \r\n", __func__, __LINE__);
#else
            // set wps led color to white
            system("led_wps_active 0");
            wifi_hal_dbg_print("%s:%d set wps led color to white\r\n", __func__, __LINE__);
#endif //defined(_SR213_PRODUCT_REQ_) && defined(FEATURE_RDKB_LED_MANAGER)
            break;

        default:
            wifi_hal_info_print("%s:%d wps event[%d] not handle\r\n", __func__, __LINE__, data.event);
            break;
    }

    return 0;
}

int platform_get_country_code_default(char *code)
{
    char value[BUFFER_LENGTH_WIFIDB] = {0};
    FILE *fp = NULL;

#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
    fp = popen("grep \"REGION=\" /tmp/serial.txt | cut -d '=' -f 2 | tr -d '\r\n'","r");
#else
    fp = popen("cat /data/.customerId", "r");
#endif

    if (fp != NULL) {
        while(fgets(value, sizeof(value), fp) != NULL) {
#if defined(SKYSR300_PORT) || defined(SKYSR213_PORT)
            strncpy(code, value, strlen(value));
#else
            strncpy(code, value, strlen(value)-1);
#endif
        }
        pclose(fp);
        return 0;
    }
    return -1;
}
#ifdef CONFIG_IEEE80211BE
int platform_get_mld_address_default(UINT vap_index, mac_address_t out_addr)
{
    wifi_interface_info_t *interface;

    interface = get_interface_by_vap_index(vap_index);
    if (interface == NULL) {
        return RETURN_ERR;
    }

    memcpy(out_addr, interface->mac, sizeof(mac_address_t));

    return RETURN_OK;
}
#endif

int nvram_get_current_password(char *l_password, int vap_index)
{
    return nvram_get_default_password(l_password, vap_index);
}

int nvram_get_current_ssid(char *l_ssid, int vap_index)
{
    char nvram_name[NVRAM_NAME_SIZE];
    char interface_name[8];
    int len;
    char *ssid;

    memset(interface_name, 0, sizeof(interface_name));
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, interface_name);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, interface_name);
#endif
    snprintf(nvram_name, sizeof(nvram_name), "%s_ssid", interface_name);
#if defined(WLDM_21_2)
    ssid = wlcsm_nvram_get(nvram_name);
#else
    ssid = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (ssid == NULL) {
        wifi_hal_error_print("%s:%d nvram ssid value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    len = strlen(ssid);
    if (len < 0 || len > 63) {
        wifi_hal_error_print("%s:%d invalid ssid length [%d], expected length is [0..63]\r\n",
            __func__, __LINE__, len);
        return -1;
    }
    for (int i = 0; i < len; i++) {
        if (!((ssid[i] >= ' ') && (ssid[i] <= '~'))) {
            wifi_hal_error_print("%s:%d: Invalid character %c in SSID\r\n", __func__, __LINE__,
                ssid[i]);
            return -1;
        }
    }
    strncpy(l_ssid, ssid, (len + 1));
    return 0;
}

int nvram_get_default_xhs_ssid(char *l_ssid, int vap_index)
{
    char nvram_name[NVRAM_NAME_SIZE];
    int len;
    char *ssid;

    snprintf(nvram_name, sizeof(nvram_name), "xhs_ssid");
#if defined(WLDM_21_2)
    ssid = wlcsm_nvram_get(nvram_name);
#else
    ssid = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (ssid == NULL) {
        wifi_hal_error_print("%s:%d nvram ssid value is NULL\r\n", __func__, __LINE__);
        return -1;
    }
    len = strlen(ssid);
    if (len < 0 || len > 63) {
        wifi_hal_error_print("%s:%d invalid ssid length [%d], expected length is [0..63]\r\n", __func__, __LINE__, len);
        return -1;
    }
    strncpy(l_ssid, ssid, (len + 1));
    wifi_hal_dbg_print("%s:%d vap[%d] ssid:%s nvram name:%s\r\n", __func__, __LINE__, vap_index, l_ssid, nvram_name);
    return 0;
}

static int get_control_side_band(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    wifi_radio_info_t *radio;
    int sec_chan_offset, freq;
    char country[8];

    radio = get_radio_by_rdk_index(index);
    get_coutry_str_from_code(operationParam->countryCode, country);

    freq = ieee80211_chan_to_freq(country, operationParam->operatingClass, operationParam->channel);
    sec_chan_offset = get_sec_channel_offset(radio, freq);

    return sec_chan_offset;
}

static char *channel_width_to_string_convert(wifi_channelBandwidth_t channelWidth)
{
    switch(channelWidth)
    {
    case WIFI_CHANNELBANDWIDTH_20MHZ:
        return "20";
    case WIFI_CHANNELBANDWIDTH_40MHZ:
        return "40";
    case WIFI_CHANNELBANDWIDTH_80MHZ:
        return "80";
    case WIFI_CHANNELBANDWIDTH_160MHZ:
        return "160";
#ifdef CONFIG_IEEE80211BE
    case WIFI_CHANNELBANDWIDTH_320MHZ:
        return "320";
#endif /* CONFIG_IEEE80211BE */
    case WIFI_CHANNELBANDWIDTH_80_80MHZ:
    default:
        return NULL;
    }
}

static int get_chanspec_string(wifi_radio_operationParam_t *operationParam, char *chspec, wifi_radio_index_t index)
{
    char *sideband = "";
    char *band = "";
    char *bw = NULL;

    if (operationParam->band != WIFI_FREQUENCY_2_4_BAND) {
        bw = channel_width_to_string_convert(operationParam->channelWidth);
        if (bw == NULL) {
            wifi_hal_error_print("%s:%d: Channel width %d not supported in radio index: %d\n", __func__, __LINE__, operationParam->channelWidth, index);
            return -1;
        }
    }

    if (operationParam->band == WIFI_FREQUENCY_6_BAND) {
        band = "6g";
    }
    if (operationParam->channelWidth == WIFI_CHANNELBANDWIDTH_20MHZ) {
        sprintf(chspec, "%s%d", band, operationParam->channel);
    }
    else if ((operationParam->channelWidth == WIFI_CHANNELBANDWIDTH_40MHZ) && (operationParam->band != WIFI_FREQUENCY_6_BAND)) {
        sideband = (get_control_side_band(index, operationParam)) == 1 ? "l" : "u";
        sprintf(chspec, "%d%s", operationParam->channel, sideband);
    }
    else {
        sprintf(chspec, "%s%d/%s", band, operationParam->channel, bw);
    }
    return 0;
}

int platform_set_radio(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    char temp_buff[BUF_SIZE];
    char param_name[NVRAM_NAME_SIZE];
    char chspecbuf[NVRAM_NAME_SIZE];
    memset(chspecbuf, 0 ,sizeof(chspecbuf));
    memset(param_name, 0 ,sizeof(param_name));
    memset(temp_buff, 0 ,sizeof(temp_buff));
    wifi_hal_dbg_print("%s:%d: Enter radio index:%d\n", __func__, __LINE__, index);

    memset(param_name, 0 ,sizeof(param_name));
    sprintf(param_name, "wl%d_auto_cha", index);
    set_decimal_nvram_param(param_name, operationParam->autoChannelEnabled);

    if (operationParam->autoChannelEnabled) {
        set_string_nvram_param("acsd_restart", "yes");
        memset(param_name, 0 ,sizeof(param_name));
        sprintf(param_name, "wl%d_channel", index);
        set_decimal_nvram_param(param_name, 0);

        memset(param_name, 0 ,sizeof(param_name));
        sprintf(param_name, "wl%d_chanspec", index);
        set_decimal_nvram_param(param_name, 0);
    } else {
        memset(param_name, 0 ,sizeof(param_name));
        sprintf(param_name, "wl%d_channel", index);
        set_decimal_nvram_param(param_name, operationParam->channel);

        get_chanspec_string(operationParam, chspecbuf, index);
        memset(param_name, 0 ,sizeof(param_name));
        sprintf(param_name, "wl%d_chanspec", index);
        set_string_nvram_param(param_name, chspecbuf);
    }

    memset(param_name, 0 ,sizeof(param_name));
    sprintf(param_name, "wl%d_dtim", index);
    set_decimal_nvram_param(param_name, operationParam->dtimPeriod);

    memset(param_name, 0 ,sizeof(param_name));
    sprintf(param_name, "wl%d_frag", index);
    set_decimal_nvram_param(param_name, operationParam->fragmentationThreshold);

    memset(param_name, 0 ,sizeof(param_name));
    sprintf(param_name, "wl%d_nband", index);
    set_decimal_nvram_param(param_name, operationParam->band);

    memset(param_name, 0 ,sizeof(param_name));
    memset(temp_buff, 0 ,sizeof(temp_buff));
    sprintf(param_name, "wl%d_oper_stands", index);
    get_radio_variant_str_from_int(operationParam->variant, temp_buff);
    set_string_nvram_param(param_name, temp_buff);

    memset(param_name, 0 ,sizeof(param_name));
    sprintf(param_name, "wl%d_bcn", index);
    set_decimal_nvram_param(param_name, operationParam->beaconInterval);

#if defined(MLO_ENAB)
    if (_platform_init_done != FALSE) {
        /* Check radio status and bring it up if _platform_init_done is true */
        platform_radio_up(index, TRUE);
        platform_vap_enable_update(NULL, -1, index, operationParam);
    }
#endif /* MLO_ENAB */
    return 0;
}

#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)

#define ASSOC_DRIVER_CTRL 0
#define ASSOC_HOSTAP_STATUS_CTRL 1
#define ASSOC_HOSTAP_FULL_CTRL 2

/*
 * Check if split_assoc_req need reconfiguration to new value
 * [in] vap_index
 * [in] hostap_mgt_frame_ctrl
 * [out] assoc_ctrl
*/
static bool needs_conf_split_assoc_req(uint vap_index, int hostap_mgt_frame_ctrl, int *assoc_ctrl)
{
    char interface_name[8] = { 0 };
    int curr_assoc_ctrl;

    if (get_interface_name_from_vap_index(vap_index, interface_name) != RETURN_OK) {
        wifi_hal_error_print("%s:%d failed to get interface name for vap index: %d, err: %d (%s)\n",
            __func__, __LINE__, vap_index, errno, strerror(errno));
        return false;
    }

    if (hostap_mgt_frame_ctrl) {
        *assoc_ctrl = ASSOC_HOSTAP_FULL_CTRL;
    } else if (is_wifi_hal_vap_hotspot_open(vap_index) ||
        is_wifi_hal_vap_hotspot_secure(vap_index)) {
        *assoc_ctrl = ASSOC_HOSTAP_STATUS_CTRL;
    } else {
        *assoc_ctrl = ASSOC_DRIVER_CTRL;
    }

    if (wl_iovar_getint(interface_name, "split_assoc_req", &curr_assoc_ctrl) < 0) {
        wifi_hal_error_print("%s:%d failed to get split_assoc_req for %s, err: %d (%s)\n", __func__,
            __LINE__, interface_name, errno, strerror(errno));
        return false;
    }

    if (*assoc_ctrl != curr_assoc_ctrl) {
        wifi_hal_info_print("### %s: %s split_assoc_req ctrl=%d curr=%d ###\n", __func__,
            interface_name, *assoc_ctrl, curr_assoc_ctrl);
        return true;
    }

    return false;
}

/*
 * Check if mbssid_num_frames need reconfiguration to new value
 * [in] radio_index
 * [out] mbssid_num_frames
*/
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
static bool needs_conf_mbssid_num_frames(int radio_index, int *mbssid_num_frames)
{
    char interface_name[IFNAMSIZ] = { 0 };
    int curr_mbssid_num_frames;

    *mbssid_num_frames = 1;

    snprintf(interface_name, sizeof(interface_name), "wl%d", radio_index);

    if (wl_iovar_getint(interface_name, "mbssid_num_frames", &curr_mbssid_num_frames) < 0) {
        wifi_hal_error_print("%s:%d failed to get mbssid_num_frames for %s, err: %d (%s)\n",
            __func__, __LINE__, interface_name, errno, strerror(errno));
        return false;
    }
    if (*mbssid_num_frames != curr_mbssid_num_frames) {
        wifi_hal_info_print("### %s: %s mbssid_num_frames ctrl=%d curr=%d ###\n", __func__,
            interface_name, *mbssid_num_frames, curr_mbssid_num_frames);
        return true;
    }
    return false;
}
#endif // defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)

static int platform_set_hostap_ctrl(wifi_radio_info_t *radio, uint vap_index, int enable)
{
    int assoc_ctrl;
    char buf[128] = { 0 };
    char interface_name[8] = { 0 };
    struct maclist *maclist = (struct maclist *)buf;
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
    int mbssid_num_frames = 1;
#endif // defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
    bool split_assoc_req_change = false;
    bool mbssid_num_frames_change = false;

    if (get_interface_name_from_vap_index(vap_index, interface_name) != RETURN_OK) {
        wifi_hal_error_print("%s:%d failed to get interface name for vap index: %d, err: %d (%s)\n",
            __func__, __LINE__, vap_index, errno, strerror(errno));
        return RETURN_ERR;
    }

    if (wl_iovar_set(interface_name, "usr_beacon", &enable, sizeof(enable)) < 0) {
        wifi_hal_error_print("%s:%d failed to set usr_beacon %d for %s, err: %d (%s)\n", __func__,
            __LINE__, enable, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }

    if (wl_iovar_set(interface_name, "usr_probresp", &enable, sizeof(enable)) < 0) {
        wifi_hal_error_print("%s:%d failed to set usr_probresp %d for %s, err: %d (%s)\n", __func__,
            __LINE__, enable, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }

    maclist->count = 0;
    if (wl_ioctl(interface_name, WLC_SET_PROBE_FILTER, maclist, sizeof(maclist->count)) < 0) {
        wifi_hal_error_print("%s:%d failed to reset probe filter for %s, err: %d (%s)\n", __func__,
            __LINE__, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }

    if (enable) {
        maclist->count = 1;
        memset(&maclist->ea[0], 0xff, sizeof(maclist->ea[0]));
        if (wl_ioctl(interface_name, WLC_SET_PROBE_FILTER, maclist, sizeof(buf)) < 0) {
            wifi_hal_error_print("%s:%d failed to set probe filter for %s, err: %d (%s)\n",
                __func__, __LINE__, interface_name, errno, strerror(errno));
            return RETURN_ERR;
        }
    }

    if (wl_iovar_set(interface_name, "usr_auth", &enable, sizeof(enable)) < 0) {
        wifi_hal_error_print("%s:%d failed to set usr_auth %d for %s, err: %d (%s)\n", __func__,
            __LINE__, enable, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }

    split_assoc_req_change = needs_conf_split_assoc_req(vap_index, enable, &assoc_ctrl);
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
    mbssid_num_frames_change = needs_conf_mbssid_num_frames(radio->rdk_radio_index, &mbssid_num_frames);
#endif
    if (split_assoc_req_change == false && mbssid_num_frames_change == false) {
        return RETURN_OK;
    }
    /* split_assoc_req, mbssid_num_frames cponfiguration change needs interface down-up */
#if !(defined(MLO_ENAB))
    wifi_hal_info_print("%s:%d Set interface %s down-up to change split assoc\n", __func__,
        __LINE__, interface_name);
    if (wl_ioctl(interface_name, WLC_DOWN, NULL, 0) < 0) {
        wifi_hal_error_print("%s:%d failed to set interface down for %s, err: %d (%s)\n", __func__,
            __LINE__, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }
#endif /* MLO_ENAB */
    if (split_assoc_req_change) {
        char name[32 + sizeof("_split_assoc_req")];

        if (wl_iovar_set(interface_name, "split_assoc_req", &assoc_ctrl, sizeof(assoc_ctrl)) < 0) {
            wifi_hal_error_print("%s:%d failed to set split_assoc_req %d for %s, err: %d (%s)\n",
                __func__, __LINE__, assoc_ctrl, interface_name, errno, strerror(errno));
            return RETURN_ERR;
        }

        (void)snprintf(name, sizeof(name), "%s_split_assoc_req", interface_name);
        wifi_hal_info_print("%s:%d Writing nvram %s=%d\n", __func__,__LINE__, name, assoc_ctrl);
        set_decimal_nvram_param(name, assoc_ctrl);
    }

#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
    if (mbssid_num_frames_change) {
        char nvram_name[IFNAMSIZ + sizeof("_mbssid_num_frames")];
        char radio_dev[IFNAMSIZ];

        snprintf(radio_dev, sizeof(radio_dev), "wl%d", radio->rdk_radio_index);
        // supported by driver version 23.2.1
        if (wl_iovar_set(radio_dev, "mbssid_num_frames", &mbssid_num_frames,
                sizeof(mbssid_num_frames)) < 0) {
            wifi_hal_error_print("%s:%d failed to set mbssid_num_frames %d for %s, err: %d (%s)\n",
                __func__, __LINE__, mbssid_num_frames, radio_dev, errno, strerror(errno));
            return RETURN_ERR;
        }
        snprintf(nvram_name, sizeof(nvram_name), "%s_mbssid_num_frames", radio_dev);
        wifi_hal_info_print("%s:%d Writing nvram %s=%d\n", __func__,__LINE__, 
            nvram_name, mbssid_num_frames);
        set_decimal_nvram_param(nvram_name, mbssid_num_frames);
    }
#endif // defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT) || defined(TCXB8_PORT) || defined(XER2_PORT)
    nvram_commit();

#if !(defined(MLO_ENAB))
    if (wl_ioctl(interface_name, WLC_UP, NULL, 0) < 0) {
        wifi_hal_error_print("%s:%d failed to set interface up for %s, err: %d (%s)\n", __func__,
            __LINE__, interface_name, errno, strerror(errno));
        return RETURN_ERR;
    }
#endif /* MLO_ENAB */
    return RETURN_OK;
}
#endif // FEATURE_HOSTAP_MGMT_FRAME_CTRL

#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
#if defined(MLO_ENAB)
/*
 * Snapshot each VAP's current MLD unit before platform_mld_update() clears it, so a link removal
 * can later refresh the RNR of the VAP's former MLD partners.
 */
static void platform_snapshot_mld_units(wifi_vap_info_map_t *map, u8 old_mld_unit[MAX_NUM_VAP_PER_RADIO])
{
    for (unsigned int index = 0; index < map->num_vaps; index++) {
        int vap_index;
        u8 unit;

        /* Should not happen, but check just in case */
        if (index >= MAX_NUM_VAP_PER_RADIO) {
            wifi_hal_error_print("%s:%d: num_vaps %u exceeds MAX_NUM_VAP_PER_RADIO %d, MLD snapshot "
                "truncated; former partners of remaining VAPs will not be RNR-refreshed\n",
                __func__, __LINE__, map->num_vaps, MAX_NUM_VAP_PER_RADIO);
            break;
        }

        vap_index = map->vap_array[index].vap_index;
        unit = (vap_index >= 0 && vap_index < MAX_VAP) ? _vap_mld_unit[vap_index] : UNDEFINED_MLD_ID;
        old_mld_unit[index] = (unit >= 0 && unit < MLD_UNIT_COUNT) ? unit : UNDEFINED_MLD_ID;
    }
}
#endif /* MLO_ENAB */

static void platform_beacon_update(wifi_radio_index_t r_index, wifi_vap_info_map_t *map,
    const u8 old_mld_unit[MAX_NUM_VAP_PER_RADIO])
{
    wifi_radio_info_t *radio = get_radio_by_rdk_index(r_index);
#if !defined(MLO_ENAB)
    (void)old_mld_unit;
#endif /* !MLO_ENAB */
    if (radio == NULL || map == NULL) {
        return;
    }

    for (unsigned int index = 0; index < map->num_vaps; index++) {
        if (map->vap_array[index].vap_mode != wifi_vap_mode_ap) {
            continue;
        }

#if defined(MLO_ENAB)
        wifi_mld_common_info_t *mld_cmn = &(map->vap_array[index].u.bss_info.mld_info.common_info);
        u8 cur_mld_id = (mld_cmn->mld_enable && mld_cmn->mld_id < MLD_UNIT_COUNT) ?
            (u8)mld_cmn->mld_id : UNDEFINED_MLD_ID;
        u8 old_unit = (old_mld_unit != NULL && index < MAX_NUM_VAP_PER_RADIO) ?
            old_mld_unit[index] : UNDEFINED_MLD_ID;
        /* On a link removal the VAP arrives with mld_enable == false, so its former partners are
         * never matched below and keep advertising the departed link in their RNR. Fall back to
         * the VAP's old MLD unit so those former partners are refreshed instead. */
        u8 refresh_mld_id = (cur_mld_id != UNDEFINED_MLD_ID) ? cur_mld_id : old_unit;
#endif /* MLO_ENAB */

        if ((radio->oper_param.band == WIFI_FREQUENCY_6_BAND
#if defined(MLO_ENAB)
            || refresh_mld_id != UNDEFINED_MLD_ID
#endif /* MLO_ENAB */
            )) {
            for (unsigned int radio_index = 0; radio_index < g_wifi_hal.num_radios; radio_index++) {
                wifi_interface_info_t *interface_iter = NULL;
                wifi_radio_info_t *radio_iter = get_radio_by_rdk_index(radio_index);

                if (radio_iter == NULL || radio_iter->oper_param.enable == false) {
                    continue;
                }

                hash_map_foreach(radio_iter->interface_map, interface_iter) {
                    if (interface_iter->vap_info.vap_mode != wifi_vap_mode_ap ||
                        !interface_iter->vap_info.u.bss_info.enabled ||
                        !interface_iter->vap_info.u.bss_info.hostap_mgt_frame_ctrl ||
                        interface_iter->vap_info.vap_index == map->vap_array[index].vap_index) {
                        continue;
                    }

                    bool update_beacon = radio->oper_param.band == WIFI_FREQUENCY_6_BAND &&
                        radio_iter->oper_param.band != WIFI_FREQUENCY_6_BAND;

#if defined(MLO_ENAB)
                    update_beacon |= (refresh_mld_id != UNDEFINED_MLD_ID) &&
                        interface_iter->vap_info.u.bss_info.mld_info.common_info.mld_enable &&
                        (u8)interface_iter->vap_info.u.bss_info.mld_info.common_info.mld_id == refresh_mld_id;
#endif /* MLO_ENAB */

                    if (!update_beacon) {
                        continue;
                    }

                    ieee802_11_set_beacon(&interface_iter->u.ap.hapd);
                }
            }
        }
    }
}
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT) || \
    defined(RDKB_ONE_WIFI_PROD) || defined(TCHCBRV2_PORT) || \
    (defined(SCXER10_PORT) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)))
// ToDo: Add Beacon rate NL support for HUB6

int nl_set_beacon_rate(int vap_index, int beacon_rate)
{
    struct nlattr *nlattr_vendor;
    struct nl_msg *msg;
    int ret = RETURN_ERR;
    wifi_interface_info_t *interface;

    interface = get_interface_by_vap_index(vap_index);
    if (interface == NULL) {
        wifi_hal_error_print("%s:%d: failed to get interface for vap index: %d\n", __func__,
            __LINE__, vap_index);
        return RETURN_ERR;
    }

    wifi_hal_dbg_print("%s:%d: Setting beacon rate %d for vap_index:%d\n", __func__, __LINE__,
        beacon_rate, vap_index);

    /* Per requirement on wifi_setApBeaconRate, user shall only select on of the following
     * rate as beacon rate
     * "1Mbps"; "5.5Mbps"; "6Mbps"; "2Mbps"; "11Mbps"; "12Mbps"; "24Mbps"*/
    if (beacon_rate == 1 || beacon_rate == 2 || beacon_rate == 5.5 || beacon_rate == 6 ||
        beacon_rate == 11 || beacon_rate == 12 || beacon_rate == 24) {
        // BCM expects rate in 500 Kbps units (×2)
        beacon_rate = beacon_rate * 2;
        wifi_hal_dbg_print(
            "%s:%d: Setting beacon rate to %d (in units of 500kbps) for vap_index:%d\n", __func__,
            __LINE__, beacon_rate, vap_index);
    } else {
        wifi_hal_error_print("%s:%d: Invalid beacon rate:%d for vap_index:%d\n", __func__, __LINE__,
            beacon_rate, vap_index);
        return RETURN_ERR;
    }

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_SET_BEACON_RATE);
    if (msg == NULL) {
        wifi_hal_error_print("%s:%d: Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    nlattr_vendor = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA);

    if (nla_put(msg, RDK_VENDOR_ATTR_BEACON_RATE, sizeof(beacon_rate), &beacon_rate) < 0) {
        wifi_hal_error_print("%s:%d: Failed to put beacon rate attribute\n", __func__, __LINE__);
        nlmsg_free(msg);
        return RETURN_ERR;
    }

    nla_nest_end(msg, nlattr_vendor);

    ret = nl80211_send_and_recv(msg, NULL, &beacon_rate, NULL, NULL);
    if (ret != RETURN_OK) {
        wifi_hal_error_print("%s:%d: failed to set beacon_rate=%d for vap_index=%d, err: %d (%s)\n",
            __func__, __LINE__, beacon_rate, vap_index, errno, strerror(errno));
        return RETURN_ERR;
    }

    return RETURN_OK;
}
#endif /* defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT)
         || defined(RDKB_ONE_WIFI_PROD) || defined(SCXER10_PORT) || defined(TCHCBRV2_PORT) */

static int set_ap_bss_color_value(int apIndex, uint32_t bssColor)
{
    wifi_interface_info_t *interface;

    wifi_hal_dbg_print("%s:%d: Set AP BSS Color %x for AP index: %d\n", __func__, __LINE__,
        bssColor, apIndex);

    interface = get_interface_by_vap_index(apIndex);
    if (interface == NULL) {
        wifi_hal_error_print("%s:%d: Failed to get interface for ap index: %d\n", __func__,
            __LINE__, apIndex);
        return RETURN_ERR;
    }

    wifi_hal_dbg_print("%s:%d: Running following command: wl -i %s he bsscolor %u\n", __func__,
        __LINE__,  interface->name, bssColor);
    v_secure_system("wl -i %s he bsscolor %u", interface->name, bssColor);
    return 0;
}

static char *platform_bss_nvram_get(unsigned int vap_index, const char *suffix)
{
    char interface_name[16] = { 0 };
    char nvram_name[NVRAM_NAME_SIZE];

    if (get_interface_name_from_vap_index(vap_index, interface_name) != RETURN_OK) {
        return NULL;
    }
    snprintf(nvram_name, sizeof(nvram_name), "%s_%s", interface_name, suffix);
#if defined(WLDM_21_2)
    return wlcsm_nvram_get(nvram_name);
#else
    return nvram_get(nvram_name);
#endif
}

static int platform_set_mbo_ap_enable(char *ifname, int32_t enable)
{
    uint8_t buf[sizeof(bcm_iov_buf_t) + BCM_XTLV_HDR_SIZE + sizeof(enable)];
    bcm_iov_buf_t *iov_buf = (bcm_iov_buf_t *)buf;
    bcm_xtlv_t *xtlv = (bcm_xtlv_t *)iov_buf->data;

    memset(buf, 0, sizeof(buf));
    iov_buf->version = WL_MBO_IOV_VERSION;
    iov_buf->id = WL_MBO_CMD_AP_ENAB;
    xtlv->id = WL_MBO_XTLV_AP_ENAB;
    xtlv->len = sizeof(enable);
    memcpy(xtlv->data, &enable, sizeof(enable));
    iov_buf->len = BCM_XTLV_HDR_SIZE + sizeof(enable);
    return wl_iovar_set(ifname, "mbo", iov_buf, sizeof(bcm_iov_buf_t) + iov_buf->len);
}

void platform_set_repurposed_bss_profile(wifi_interface_info_t *interface,
    const wifi_vap_info_t *vap)
{
    int profile_index, mbo_enable = 1, bfe_cap = -1;
    unsigned int i;
    bool role;
    char *value;

    if (interface == NULL || !wifi_hal_is_private_2g_target(vap)) {
        return;
    }
    role = wifi_hal_is_repurposed_private_2g(vap);
    profile_index = role ? get_private_2g_vap_index() : (int)vap->vap_index;
    if (profile_index < 0) {
        wifi_hal_error_print("%s:%d: no private 2.4 GHz VAP, BSS profile of %s unchanged\n",
            __func__, __LINE__, interface->name);
        return;
    }

    value = platform_bss_nvram_get(profile_index, "mbo_enable");
    if (value != NULL && value[0] != '\0') {
        mbo_enable = atoi(value) ? 1 : 0;
    }
    value = platform_bss_nvram_get(profile_index, "txbf_bfe_cap");
    if (value != NULL && value[0] != '\0' && strtoul(value, NULL, 0) != 2) {
        bfe_cap = (int)strtoul(value, NULL, 0);
    }

    wifi_hal_dbg_print("%s:%d: %s: role:%d mbo ap_enable %d, txbf_bfe_cap %d (BSS profile of vap "
        "%d)\n", __func__, __LINE__, interface->name, role, mbo_enable, bfe_cap, profile_index);
    if (platform_set_mbo_ap_enable(interface->name, mbo_enable) < 0) {
        wifi_hal_error_print("%s:%d: %s: failed to set mbo ap_enable %d, err: %d (%s)\n", __func__,
            __LINE__, interface->name, mbo_enable, errno, strerror(errno));
    }
    if (wl_iovar_set(interface->name, "txbf_bfe_cap", &bfe_cap, sizeof(bfe_cap)) < 0) {
        wifi_hal_error_print("%s:%d: %s: failed to set txbf_bfe_cap %d, err: %d (%s)\n", __func__,
            __LINE__, interface->name, bfe_cap, errno, strerror(errno));
    }
    for (i = 0; i < sizeof(g_wl_runtime_params) / sizeof(g_wl_runtime_params[0]); i++) {
        const wl_runtime_params_t *param = &g_wl_runtime_params[i];
        int setting, ret;

        if (param->bss_default == NULL) {
            continue;
        }
        setting = (int)strtol(role ? param->param_val : param->bss_default, NULL, 0);
        ret = (param->bss_ioctl != 0) ?
            wl_ioctl(interface->name, param->bss_ioctl, &setting, sizeof(setting)) :
            wl_iovar_set(interface->name, param->param_name, &setting, sizeof(setting));
        if (ret < 0) {
            wifi_hal_error_print("%s:%d: %s: failed to set %s %d, err: %d (%s)\n", __func__,
                __LINE__, interface->name, param->param_name, setting, errno, strerror(errno));
        } else {
            wifi_hal_dbg_print("%s:%d: %s: %s %d\n", __func__, __LINE__, interface->name,
                param->param_name, setting);
        }
    }
}

int platform_create_vap(wifi_radio_index_t r_index, wifi_vap_info_map_t *map)
{
    int ret = RETURN_OK;

    wifi_hal_dbg_print("%s:%d: Enter radio index:%d\n", __func__, __LINE__, r_index);
    int  index = 0, l_wps_state = 0;
    wifi_wps_t nvram_wps;
    char temp_buff[256];
    char param_name[NVRAM_NAME_SIZE];
    char interface_name[8];
    wifi_radio_info_t *radio;
    struct hostapd_config  *iconf;
    char das_ipaddr[45];
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL) && defined(MLO_ENAB)
    u8 old_mld_unit[MAX_NUM_VAP_PER_RADIO];
    bool need_down = platform_down_reqd(r_index, map);

    if (need_down)
        platform_radio_up(r_index, FALSE);
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL && MLO_ENAB */
    memset(temp_buff, 0 ,sizeof(temp_buff));
    memset(param_name, 0 ,sizeof(param_name));
    memset(interface_name, 0, sizeof(interface_name));

#if defined(MLO_ENAB) && defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
    platform_snapshot_mld_units(map, old_mld_unit);
#endif /* MLO_ENAB && FEATURE_HOSTAP_MGMT_FRAME_CTRL */
    for (index = 0; index < map->num_vaps; index++) {

        radio = get_radio_by_rdk_index(r_index);
        if (radio == NULL) {
            wifi_hal_error_print("%s:%d:Could not find radio index:%d\n", __func__, __LINE__, r_index);
            return RETURN_ERR;
        }

        iconf = &radio->iconf;
        if (iconf == NULL) {
            wifi_hal_error_print("%s:%d: hostapd conf is empty for radio %d\n", __func__, __LINE__, r_index);
            return RETURN_ERR;
        }
        memset(interface_name, 0, sizeof(interface_name));
#if defined(NEWPLATFORM_PORT) || defined(_SR213_PRODUCT_REQ_)
        get_interface_name_from_vap_index(map->vap_array[index].vap_index, interface_name);
#else
        get_ccspwifiagent_interface_name_from_vap_index(map->vap_array[index].vap_index, interface_name);
#endif

        prepare_param_name(param_name, interface_name, "_ifname");
        set_string_nvram_param(param_name, interface_name);

        memset(temp_buff, 0 ,sizeof(temp_buff));
        prepare_param_name(param_name, interface_name, "_mode");
        get_vap_mode_str_from_int_mode(map->vap_array[index].vap_mode, temp_buff);
        set_string_nvram_param(param_name, temp_buff);

        prepare_param_name(param_name, interface_name, "_radio");
        set_decimal_nvram_param(param_name, 1);

        if (map->vap_array[index].vap_mode == wifi_vap_mode_ap) {
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
            wifi_hal_info_print("%s:%d: vap_index:%d, hostap_mgt_frame_ctrl:%d\n", __func__,
                __LINE__, map->vap_array[index].vap_index,
                map->vap_array[index].u.bss_info.hostap_mgt_frame_ctrl);
            platform_set_hostap_ctrl(radio, map->vap_array[index].vap_index,
                map->vap_array[index].u.bss_info.hostap_mgt_frame_ctrl);
#endif // FEATURE_HOSTAP_MGMT_FRAME_CTRL

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT) || \
    defined(RDKB_ONE_WIFI_PROD) || defined(SCXER10_PORT) || defined(TCHCBRV2_PORT)
            // ToDo: Add Beacon rate NL support for HUB6
            wifi_hal_dbg_print("%s:%d: beacon rate for vap_index:%d is %d\n", __func__, __LINE__,
                map->vap_array[index].vap_index, map->vap_array[index].u.bss_info.beaconRate);
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
            // XER10 uses kernel 4.19 which doesn't have NL support
            char beacon_rate_str[8];
            memset(beacon_rate_str, 0 ,sizeof(beacon_rate_str));
            if (wifi_bitrate_to_str(beacon_rate_str, sizeof(beacon_rate_str),
                map->vap_array[index].u.bss_info.beaconRate)) {
                wifi_hal_error_print("%s:%d: Failed to convert beacon rate for vap_index:%d\n",
                    __func__, __LINE__, map->vap_array[index].vap_index);
                return RETURN_ERR;
            }
            wifi_hal_dbg_print("%s:%d: converted beacon rate str for vap_index:%d is %s\n", __func__,
                __LINE__, map->vap_array[index].vap_index, beacon_rate_str);
#endif /* defined(SCXER10_PORT) */
            int beacon_rate = 0;
            int current_beacon_rate = 0;
            beacon_rate = convert_enum_beaconrate_to_int(
                map->vap_array[index].u.bss_info.beaconRate);
            wifi_hal_dbg_print("%s:%d: converted beacon rate for vap_index:%d is %d\n", __func__,
                __LINE__, map->vap_array[index].vap_index, beacon_rate);
            if (wl_iovar_getint(interface_name, "force_bcn_rspec", &current_beacon_rate) < 0) {
                wifi_hal_error_print("%s:%d Failed to get current beacon rate for interface: %s\n", __func__, __LINE__,
                    interface_name);
            }

            /* Deal with WL_RSPEC_RATE_MASK -> 0xff to be able to convert into int value (backward compativility)
             * also divide by 2 since BCM stores rate in 500 Kbps units (×2) */
            current_beacon_rate &= 0xff;
            wifi_hal_dbg_print("%s:%d: current beacon rate for vap_index:%d is %d\n", __func__, __LINE__,
                map->vap_array[index].vap_index, current_beacon_rate / 2);
            if (beacon_rate != (current_beacon_rate / 2)) {
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
                // XER10 uses kernel 4.19 which doesn't have NL support
                if (wifi_setApBeaconRate(map->vap_array[index].vap_index, beacon_rate_str) != RETURN_OK) {
                    wifi_hal_error_print("%s:%d: Failed to set beacon rate %s for vap_index:%d\n",
                        __func__, __LINE__, beacon_rate_str, map->vap_array[index].vap_index);
                    return RETURN_ERR;
                }
#else
                if (nl_set_beacon_rate(map->vap_array[index].vap_index, beacon_rate) !=
                    RETURN_OK) {
                    wifi_hal_error_print("%s:%d: Failed to set beacon rate %d for vap_index:%d\n",
                        __func__, __LINE__, beacon_rate, map->vap_array[index].vap_index);
                    return RETURN_ERR;
                }
                prepare_param_name(param_name, interface_name, "_force_bcn_rspec");
                // BCM nvram expects rate in 500 Kbps units (×2), similar as in nl_set_beacon_rate
                set_decimal_nvram_param(param_name, beacon_rate*2);
#endif /* defined(SCXER10_PORT) */
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL) && defined(MLO_ENAB)
                need_down = TRUE;
#endif /* MLO_ENAB */
            }
#endif /* defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT) 
         || defined(RDKB_ONE_WIFI_PROD) || defined(SCXER10_PORT) || defined(TCHCBRV2_PORT) */

            prepare_param_name(param_name, interface_name, "_akm");
            memset(temp_buff, 0 ,sizeof(temp_buff));
            if (get_security_mode_str_from_int(map->vap_array[index].u.bss_info.security.mode, map->vap_array[index].vap_index, temp_buff) == RETURN_OK) {
                set_string_nvram_param(param_name, temp_buff);
            }

            prepare_param_name(param_name, interface_name, "_crypto");
            memset(temp_buff, 0 ,sizeof(temp_buff));
            if (get_security_encryption_mode_str_from_int(map->vap_array[index].u.bss_info.security.encr, map->vap_array[index].vap_index, temp_buff) == RETURN_OK) {
                set_string_nvram_param(param_name, temp_buff);
            }

            prepare_param_name(param_name, interface_name, "_mfp");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.security.mfp);

            prepare_param_name(param_name, interface_name, "_ap_isolate");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.isolation);

            prepare_param_name(param_name, interface_name, "_vap_enabled");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.enabled);

            prepare_param_name(param_name, interface_name, "_closed");
            set_decimal_nvram_param(param_name, !map->vap_array[index].u.bss_info.showSsid);

            prepare_param_name(param_name, interface_name, "_bss_maxassoc");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.bssMaxSta);

            /*
             * RDKB-52611:
             * Call API to populate the 'bssMaxSta' value in driver context (wl) for corresponding VAP index.
             */
            wifi_setApMaxAssociatedDevices(map->vap_array[index].vap_index, map->vap_array[index].u.bss_info.bssMaxSta);

            if (strlen(map->vap_array[index].repurposed_vap_name) == 0) {
                prepare_param_name(param_name, interface_name, "_ssid");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.ssid);
            } else {
                wifi_hal_info_print("%s is repurposed to %s hence not setting in nvram \n",map->vap_array[index].vap_name,map->vap_array[index].repurposed_vap_name);
            }

            nvram_wps = map->vap_array[index].u.bss_info.wps;
            if (wifi_hal_is_repurposed_private_2g(&map->vap_array[index])) {
                memset(&nvram_wps, 0, sizeof(nvram_wps));
            }

            memset(temp_buff, 0 ,sizeof(temp_buff));
            prepare_param_name(param_name, interface_name, "_wps_mode");
            if (nvram_wps.enable) {
                strcpy(temp_buff, "enabled");
            } else {
                strcpy(temp_buff, "disabled");
            }
            set_string_nvram_param(param_name, temp_buff);

            prepare_param_name(param_name, interface_name, "_wps_device_pin");
            set_string_nvram_param(param_name, nvram_wps.pin);

            memset(temp_buff, 0 ,sizeof(temp_buff));
            prepare_param_name(param_name, interface_name, "_wps_method_enabled");
            wps_enum_to_string(nvram_wps.methods, temp_buff, sizeof(temp_buff));
            set_string_nvram_param(param_name, temp_buff);

            l_wps_state = nvram_wps.enable ? WPS_STATE_CONFIGURED : 0;
            /* WPS is not supported in 6G */
            if (radio->oper_param.band == WIFI_FREQUENCY_6_BAND) {
                l_wps_state = 0;
            }
            if (l_wps_state && (!map->vap_array[index].u.bss_info.showSsid)) {
                l_wps_state = 0;
            }
            prepare_param_name(param_name, interface_name, "_wps_config_state");
            set_decimal_nvram_param(param_name, l_wps_state);

            if ((get_security_mode_support_radius(map->vap_array[index].u.bss_info.security.mode))|| is_wifi_hal_vap_hotspot_open(map->vap_array[index].vap_index)) {

                prepare_param_name(param_name, interface_name, "_radius_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.port);

                prepare_param_name(param_name, interface_name, "_radius_ipaddr");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.ip);

                prepare_param_name(param_name, interface_name, "_radius_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.key);

                prepare_param_name(param_name, interface_name, "_radius2_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.s_port);

                prepare_param_name(param_name, interface_name, "_radius2_ipaddr");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.s_ip);

                prepare_param_name(param_name, interface_name, "_radius2_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.s_key);

                memset(&das_ipaddr, 0, sizeof(das_ipaddr));
                getIpStringFromAdrress(das_ipaddr,&map->vap_array[index].u.bss_info.security.u.radius.dasip);

                prepare_param_name(param_name, interface_name, "_radius_das_client_ipaddr");
                set_string_nvram_param(param_name, das_ipaddr);

                prepare_param_name(param_name, interface_name, "_radius_das_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.daskey);

                prepare_param_name(param_name, interface_name, "_radius_das_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.radius.dasport);
            } else {

                if (strlen(map->vap_array[index].repurposed_vap_name) == 0) {
                    prepare_param_name(param_name, interface_name, "_wpa_psk");
                    set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.security.u.key.key);
                } else {
                    wifi_hal_info_print("%s is repurposed to %s hence not setting in nvram \n",map->vap_array[index].vap_name,map->vap_array[index].repurposed_vap_name);
                }
            }

            prepare_param_name(param_name, interface_name, "_hessid");
            set_string_nvram_param(param_name, map->vap_array[index].u.bss_info.interworking.interworking.hessid);

            prepare_param_name(param_name, interface_name, "_venuegrp");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.interworking.interworking.venueGroup);

            prepare_param_name(param_name, interface_name, "_venuetype");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.bss_info.interworking.interworking.venueType);
    
            prepare_param_name(param_name, interface_name, "_bcnprs_txpwr_offset");
            set_decimal_nvram_param(param_name, abs(map->vap_array[index].u.bss_info.mgmtPowerControl));
            wifi_setApManagementFramePowerControl(map->vap_array[index].vap_index, map->vap_array[index].u.bss_info.mgmtPowerControl);

            set_ap_bss_color_value(map->vap_array[index].vap_index, iconf->he_op.he_bss_color_disabled ? 0 : iconf->he_op.he_bss_color);
        } else if (map->vap_array[index].vap_mode == wifi_vap_mode_sta) {

            prepare_param_name(param_name, interface_name, "_akm");
            memset(temp_buff, 0 ,sizeof(temp_buff));
            if (get_security_mode_str_from_int(map->vap_array[index].u.sta_info.security.mode, map->vap_array[index].vap_index, temp_buff) == RETURN_OK) {
                set_string_nvram_param(param_name, temp_buff);
            }

            prepare_param_name(param_name, interface_name, "_crypto");
            memset(temp_buff, 0 ,sizeof(temp_buff));
            if (get_security_encryption_mode_str_from_int(map->vap_array[index].u.sta_info.security.encr, map->vap_array[index].vap_index, temp_buff) == RETURN_OK) {
                set_string_nvram_param(param_name, temp_buff);
            }

            prepare_param_name(param_name, interface_name, "_mfp");
            set_decimal_nvram_param(param_name, map->vap_array[index].u.sta_info.security.mfp);

            prepare_param_name(param_name, interface_name, "_ssid");
            set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.ssid);


            if ((get_security_mode_support_radius(map->vap_array[index].u.sta_info.security.mode))|| is_wifi_hal_vap_hotspot_open(map->vap_array[index].vap_index)) {

                prepare_param_name(param_name, interface_name, "_radius_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.port);

                prepare_param_name(param_name, interface_name, "_radius_ipaddr");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.ip);

                prepare_param_name(param_name, interface_name, "_radius_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.key);

                prepare_param_name(param_name, interface_name, "_radius2_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.s_port);

                prepare_param_name(param_name, interface_name, "_radius2_ipaddr");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.s_ip);

                prepare_param_name(param_name, interface_name, "_radius2_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.s_key);

                memset(&das_ipaddr, 0, sizeof(das_ipaddr));
                getIpStringFromAdrress(das_ipaddr,&map->vap_array[index].u.sta_info.security.u.radius.dasip);

                prepare_param_name(param_name, interface_name, "_radius_das_client_ipaddr");
                set_string_nvram_param(param_name, das_ipaddr);

                prepare_param_name(param_name, interface_name, "_radius_das_key");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.daskey);

                prepare_param_name(param_name, interface_name, "_radius_das_port");
                set_decimal_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.radius.dasport);

            } else {
                prepare_param_name(param_name, interface_name, "_wpa_psk");
                set_string_nvram_param(param_name, map->vap_array[index].u.sta_info.security.u.key.key);
            }
        }
#if defined(MLO_ENAB)
        platform_mld_update(&map->vap_array[index]);
#endif /* MLO_ENAB */
    }

#if defined(MLO_ENAB)
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
    if (need_down && _platform_init_done) {
        /* Bring IF up only after platform init has completed.
         * Keep IF down during initialization.
         */
        platform_radio_up(r_index, TRUE);
    }
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */

    if (_platform_init_done) {
        if (platform_vap_enable_update(map, 1, -1, NULL) == RETURN_ERR) {
            wifi_hal_error_print("%s:%d: radio index:%d repurposed VAP not brought up\n", __func__,
                __LINE__, r_index);
            ret = RETURN_ERR;
        }
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
        platform_beacon_update(r_index, map, old_mld_unit);
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */
    }
#else /* !MLO_ENAB */
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL)
    platform_beacon_update(r_index, map, NULL);
#endif /* FEATURE_HOSTAP_MGMT_FRAME_CTRL */
#endif /* MLO_ENAB */
    return ret;
}

int platform_pre_create_vap(wifi_radio_index_t index, wifi_vap_info_map_t *map)
{
#if defined(_SR213_PRODUCT_REQ_)
    char interface_name[10];
    char param[128];
    wifi_vap_info_t *vap;
    unsigned int vap_itr = 0;

    for (vap_itr=0; vap_itr < map->num_vaps; vap_itr++) {
        memset(interface_name, 0, sizeof(interface_name));
        memset(param, 0, sizeof(param));
        vap = &map->vap_array[vap_itr];
        get_interface_name_from_vap_index(vap->vap_index, interface_name);
        snprintf(param, sizeof(param), "%s_bss_enabled", interface_name);
        if (vap->vap_mode == wifi_vap_mode_ap) {
            if (vap->u.bss_info.enabled) {
#if defined(WLDM_21_2)
                wlcsm_nvram_set(param, "1");
#else
                nvram_set(param, "1");
#endif // defined(WLDM_21_2)
            }else {
#if defined(WLDM_21_2)
                wlcsm_nvram_set(param, "0");
#else
                nvram_set(param, "0");
#endif // defined(WLDM_21_2)
            }
        }else if (vap->vap_mode == wifi_vap_mode_sta) {
            if (vap->u.sta_info.enabled) {
#if defined(WLDM_21_2)
                wlcsm_nvram_set(param, "1");
#else
                nvram_set(param, "1");
#endif // defined(WLDM_21_2)
            } else {
#if defined(WLDM_21_2)
                wlcsm_nvram_set(param, "0");
#else
                nvram_set(param, "0");
#endif // defined(WLDM_21_2)
            }
        }
    }
#endif //defined(_SR213_PRODUCT_REQ_)
    return 0;
}

int wifi_setQamPlus(void *priv)
{
    return 0;
}

int wifi_setApRetrylimit(void *priv)
{
    return 0;
}

int platform_flags_init(int *flags)
{
    *flags = PLATFORM_FLAGS_PROBE_RESP_OFFLOAD | PLATFORM_FLAGS_STA_INACTIVITY_TIMER;
    return 0;
}

int platform_get_aid(void* priv, u16* aid, const u8* addr)
{
#if defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL) || defined(XB10_PORT)
    int ret;
    sta_info_t sta_info;
    wifi_interface_info_t *interface = (wifi_interface_info_t *)priv;

    ret = wl_iovar_getbuf(interface->name, "sta_info", addr, ETHER_ADDR_LEN, &sta_info,
        sizeof(sta_info));
    if (ret < 0) {
        wifi_hal_error_print("%s:%d failed to get sta info, err: %d (%s)\n", __func__, __LINE__,
            errno, strerror(errno));
        return RETURN_ERR;
    }

    *aid = sta_info.aid;

    wifi_hal_dbg_print("%s:%d sta aid %d\n", __func__, __LINE__, *aid);
#endif // defined(FEATURE_HOSTAP_MGMT_FRAME_CTRL) || defined(XB10_PORT)
    return 0;
}

int platform_free_aid(void* priv, u16* aid)
{
    return 0;
}

int platform_sync_done(void* priv)
{
    return 0;
}

int platform_get_channel_bandwidth(wifi_radio_index_t index,  wifi_channelBandwidth_t *channelWidth)
{
    return 0;
}

int platform_get_acl_num(int vap_index, uint *acl_count)
{
    return 0;
}

int nvram_get_mgmt_frame_power_control(int vap_index, int* output_dbm)
{
    char nvram_name[NVRAM_NAME_SIZE];
    char interface_name[8];
    char *str_value;

    if (output_dbm == NULL) {
        wifi_hal_error_print("%s:%d - Null output buffer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memset(interface_name, 0, sizeof(interface_name));
#ifdef NEWPLATFORM_PORT
    get_interface_name_from_vap_index(vap_index, interface_name);
#else
    get_ccspwifiagent_interface_name_from_vap_index(vap_index, interface_name);
#endif
    snprintf(nvram_name, sizeof(nvram_name), "%s_bcnprs_txpwr_offset", interface_name);
#if defined(WLDM_21_2)
    str_value = wlcsm_nvram_get(nvram_name);
#else
    str_value = nvram_get(nvram_name);
#endif // defined(WLDM_21_2)
    if (str_value == NULL) {
        wifi_hal_error_print("%s:%d nvram %s value is NULL\r\n", __func__, __LINE__, nvram_name);
        return RETURN_ERR;
    }

    *output_dbm = 0 - atoi(str_value);
    wifi_hal_dbg_print("%s:%d - MFPC for VAP %d is %d\n", __func__, __LINE__, vap_index, *output_dbm);
    return RETURN_OK;
}

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(RDKB_ONE_WIFI_PROD) || defined(SCXER10_PORT)

static int get_radio_phy_temp_handler(struct nl_msg *msg, void *arg)
{
    int t;
    struct nlattr *nlattr;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    static struct nla_policy vendor_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_WIPHY_TEMP] = { .type = NLA_S32 },
    };
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    unsigned int *temp = (unsigned int *)arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
        vendor_policy) < 0) {
        wifi_hal_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb_vendor[RDK_VENDOR_ATTR_WIPHY_TEMP] == NULL) {
        wifi_hal_error_print("%s:%d wiphy temp attribute is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    t = nla_get_s32(tb_vendor[RDK_VENDOR_ATTR_WIPHY_TEMP]);
    *temp  = t >= 0 ? t : 0;

    return NL_SKIP;
}

static int get_radio_phy_temp(wifi_interface_info_t *interface, unsigned int *temp)
{
    struct nl_msg *msg;
    int ret = RETURN_ERR;

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_WIPHY_TEMP);
    if (msg == NULL) {
        wifi_hal_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    ret = nl80211_send_and_recv(msg, get_radio_phy_temp_handler, temp, NULL, NULL);
    if (ret) {
        wifi_hal_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

int platform_get_radio_phytemperature(wifi_radio_index_t index,
    wifi_radioTemperature_t *radioPhyTemperature)
{
    wifi_radio_info_t *radio;
    wifi_interface_info_t *interface;

#ifndef FEATURE_SINGLE_PHY
    radio = get_radio_by_phy_index(index);
#else //FEATURE_SINGLE_PHY
    radio = get_radio_by_rdk_index(index);
#endif //FEATURE_SINGLE_PHY
    if (radio == NULL) {
        wifi_hal_error_print("%s:%d: Failed to get radio for index: %d\n", __func__, __LINE__,
            index);
        return RETURN_ERR;
    }

    interface = get_primary_interface(radio);
    if (interface == NULL) {
        wifi_hal_error_print("%s:%d: Failed to get interface for radio index: %d\n", __func__,
            __LINE__, index);
        return RETURN_ERR;
    }

    if (get_radio_phy_temp(interface, &radioPhyTemperature->radio_Temperature)) {
        wifi_hal_error_print("%s:%d: Failed to get phy temperature for radio index: %d\n", __func__,
            __LINE__, index);
        return RETURN_ERR;
    }

    wifi_hal_dbg_print("%s:%d: radio index: %d temperature: %u\n", __func__, __LINE__, index,
        radioPhyTemperature->radio_Temperature);

    return RETURN_OK;
}

#elif defined(TCHCBRV2_PORT) || defined(_SR213_PRODUCT_REQ_) || defined(XER2_PORT)

int platform_get_radio_phytemperature(wifi_radio_index_t index,
    wifi_radioTemperature_t *radioPhyTemperature)
{
    char ifname[32];

    snprintf(ifname, sizeof(ifname), "wl%d", index);
    if (wl_iovar_getint(ifname, "phy_tempsense", &radioPhyTemperature->radio_Temperature) < 0) {
        wifi_hal_error_print("%s:%d Failed to get temperature for radio: %d\n", __func__, __LINE__,
            index);
        return RETURN_ERR;
    }
    wifi_hal_dbg_print("%s:%d Temperature is %u\n", __func__, __LINE__, radioPhyTemperature->radio_Temperature);
    return RETURN_OK;
}

#elif defined(SCXER10_PORT) || defined(SCXF10_PORT)
/* Need to be re-examined for XF10 */
int platform_get_radio_phytemperature(wifi_radio_index_t index,
    wifi_radioTemperature_t *radioPhyTemperature)
{
    return RETURN_OK;
}

#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || RDKB_ONE_WIFI_PROD

/*
 * platform_get_eco_mode determines the state of eco mode for the radio.
 */
int platform_get_eco_mode(unsigned int rdk_radio_index, bool *eco_mode)
{
#if defined(XER2_PORT) && defined(ENABLED_EDPD)
    /*
     *For XER2, nvram is used to store the eco mode state of the radio.if nvram value is 1 ecomode
     * is enabled and corresponding hardware FEM is powered down even though the kernel interface is
     * still present.
     */

    char cmd[32] = { 0 };
    char buf[2] = { 0 };
    FILE *fp = NULL;
    int value = 0;

    if ((rdk_radio_index < 0) || (rdk_radio_index) >= MAX_NUM_RADIOS) {
        wifi_hal_error_print("%s:%d invalid rdk_radio_index : %d\n", __func__, __LINE__,
            rdk_radio_index);
        return RETURN_ERR;
    }

    snprintf(cmd, sizeof(cmd), "nvram get wl%d_eco_mode", rdk_radio_index);

    if ((fp = popen(cmd, "r")) != NULL) {
        if (fgets(buf, sizeof(buf), fp) != NULL) {
            value = atoi(buf);
            if (1 == value) {
                *eco_mode = true;
            }
            wifi_hal_info_print("%s:%d: rdk_radio_index %d edpd enable %d presence %d\n", __func__,
                __LINE__, rdk_radio_index, value, *eco_mode);
        }
        pclose(fp);
    }

    return RETURN_OK;
#else
    /*
     * For platforms other than XER2 with ENABLED_EDPD, eco mode is handled differently by disabling
     * the kernel interface; therefore, return false for eco_mode.
     */
    *eco_mode = false;
    return RETURN_OK;
#endif //defined(XER2_PORT) && defined(ENABLED_EDPD)
}

#if defined(XER2_PORT) && defined(ENABLED_EDPD)
int platform_set_gpio_config_for_ecomode_xer2(const int wl_index, const bool EcoPowerDown)
{
    int rc = 0;
    int val = 0;
    int rollback_rc = 0;
    bool prev_eco_mode = EcoPowerDown;
    char ifname[32] = { 0 };

    rc = platform_get_eco_mode(wl_index, &prev_eco_mode);
    if (rc != RETURN_OK) {
        wifi_hal_error_print("%s:%d Failed to get previous ecomode state for radio index : %d\n",
            __func__, __LINE__, wl_index);
        return RETURN_ERR;
    }

    rc = v_secure_system("/etc/comcast/radio_fem_gpio_ecomode.sh %d %d", wl_index, EcoPowerDown);
    if (rc != 0) {
        wifi_hal_error_print("%s:%d Failed to set ecomode : %d for radio index : %d via script\n",
            __func__, __LINE__, EcoPowerDown, wl_index);
        return RETURN_ERR;
    }
    snprintf(ifname, sizeof(ifname), "wl%d", wl_index);
    if (EcoPowerDown) {
        /* turn off the radio at the software level */
        val = WL_RADIO_SW_DISABLE << 16 | WL_RADIO_SW_DISABLE;

        wifi_hal_dbg_print("%s:%d WLC_SET_RADIO 0x%x on %s\n", __FUNCTION__, __LINE__, val, ifname);
        if (wl_ioctl(ifname, WLC_SET_RADIO, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s:%d Failed to set radio setting for ifname %s to 0x%x\n",
                __FUNCTION__, __LINE__, ifname, val);
            goto rollback_gpio_state;
        }
    } else {
        if (wl_ioctl(ifname, WLC_GET_RADIO, &val, sizeof(val)) < 0) {
            wifi_hal_error_print("%s: Failed to get radio setting for %s\n", __FUNCTION__, ifname);
            goto rollback_gpio_state;
        }
        wifi_hal_dbg_print("%s:%d WLC_GET_RADIO 0x%x on %s\n", __FUNCTION__, __LINE__, val, ifname);

        /* in case not enabled, need enable "radio" first */
        if (val & (WL_RADIO_SW_DISABLE | WL_RADIO_HW_DISABLE)) {
            val = (WL_RADIO_SW_DISABLE | WL_RADIO_HW_DISABLE) << 16;
            wifi_hal_dbg_print("%s:%d WLC_SET_RADIO 0x%x on %s\n", __FUNCTION__, __LINE__, val,
                ifname);

            if (wl_ioctl(ifname, WLC_SET_RADIO, &val, sizeof(val)) < 0) {
                wifi_hal_error_print("%s:%d Failed to set radio setting for ifname %s to 0x%x\n",
                    __FUNCTION__, __LINE__, ifname, val);
                goto rollback_gpio_state;
            }
        }
    }

    return RETURN_OK;

rollback_gpio_state:
    if (prev_eco_mode != EcoPowerDown) {
        rollback_rc = v_secure_system("/etc/comcast/radio_fem_gpio_ecomode.sh %d %d", wl_index,
            prev_eco_mode);
        if (rollback_rc != 0) {
            wifi_hal_error_print("%s:%d Failed to rollback ecomode to : %d for radio index : %d "
                                 "after ioctl failure\n",
                __func__, __LINE__, prev_eco_mode, wl_index);
        } else {
            wifi_hal_info_print("%s:%d Rolled back ecomode to : %d for radio index : %d after "
                                "ioctl failure\n",
                __func__, __LINE__, prev_eco_mode, wl_index);
        }
    }

    return RETURN_ERR;
}
#endif // defined(XER2_PORT) && defined (ENABLED_EDPD)

#if defined(ENABLED_EDPD) && !defined(XER2_PORT)
/* EDPD - WLAN Power down control support APIs. */
#define GPIO_PIN_24G_RADIO 101
#define GPIO_PIN_5G_RADIO 102
#define GPIO_EXPORT_PATH "/sys/class/gpio/export"
#define GPIO_UNEXPORT_PATH "/sys/class/gpio/unexport"
#define GPIO_DIRECTION_PATH "/sys/class/gpio/gpio%d/direction"
#define GPIO_VALUE_PATH "/sys/class/gpio/gpio%d/value"
#ifdef DSPS_ENABLED
#define ECOMODE_SCRIPT_FILE "/lib/rdk/wifi.sh"
#else
#define ECOMODE_SCRIPT_FILE "/etc/init/wifi.sh"
#endif // DSPS_ENABLED
#define GPIO_DIRECTION_OUT "out"
#define BUFLEN_2 2

/**
 * @brief Enable EDPD ECO mode  feature control configuration
 */
static int enable_echo_feature_and_power_control_configs(void)
{
    if (check_edpdctl_enabled() && check_dpd_feature_enabled()) {
        wifi_hal_dbg_print("%s:%d: EDPD feature enabled in CPE\n", __func__, __LINE__);
        return RETURN_OK;
    }

    char cmd[BUFLEN_256] = {0};
    int rc = 0;

    snprintf(cmd, sizeof(cmd), "nvram kset wl_edpdctl_enable=1;nvram kcommit;nvram set wl_edpdctl_enable=1;nvram commit;sync");
    rc = system(cmd);
    if (rc == 0) {
        wifi_hal_dbg_print("%s:%d cmd [%s] successful \n", __func__, __LINE__, cmd);
    } else {
        wifi_hal_dbg_print("%s:%d cmd [%s] unsuccessful \n", __func__, __LINE__, cmd);
    }

#if !defined(DSPS_ENABLED)
    snprintf(cmd, sizeof(cmd), "%s dpden 1", ECOMODE_SCRIPT_FILE);
    rc = system(cmd);
    if (rc == 0) {
        wifi_hal_dbg_print("%s:%d cmd [%s] successful \n", __func__, __LINE__, cmd);
    } else {
        wifi_hal_dbg_print("%s:%d cmd [%s] unsuccessful \n", __func__, __LINE__, cmd);
    }
#endif

    return rc;
}

/**
 * @brief API to check DPD feature enabled in CPE.
 *
 * @return int - Return 1 if feature enabled else returns 0.
 */
static int check_dpd_feature_enabled(void)
{
    FILE *fp = NULL;
    int dpd_mode = 0;
    char cmd[BUFLEN_128] = {0};
    char buf[BUFLEN_2] = {0};

#ifdef DSPS_ENABLED
    snprintf(cmd, sizeof(cmd), "sh %s dsps mode 2>/dev/null | cut -d '|' -f1",
             ECOMODE_SCRIPT_FILE);
#else
    snprintf(cmd, sizeof(cmd), "%s dpden",
             ECOMODE_SCRIPT_FILE);
#endif

    if ((fp = popen(cmd, "r")) != NULL)
    {
        if (fgets(buf, sizeof(buf), fp) != NULL)
        {
            dpd_mode = atoi(buf);
        }
        pclose(fp);
    }

    wifi_hal_dbg_print("%s:%d DPD Feature is %s!!! \n", __func__, __LINE__, (dpd_mode ? "enabled" : "disabled"));
    return dpd_mode;
}

/**
 * @brief API to check EDPD control enabled in CPE.
 *
 * @return int - Return 1 if feature enabled else returns 0.
 */
static int check_edpdctl_enabled()
{
    FILE *fp = NULL;
    int edpd_status = 0;
    char cmd[BUFLEN_128] = {0};
    char buf[BUFLEN_2] = {0};

    snprintf(cmd, sizeof(cmd), "nvram kget wl_edpdctl_enable");
    if ((fp = popen(cmd, "r")) != NULL)
    {
        if (fgets(buf, sizeof(buf), fp) != NULL)
        {
            edpd_status = atoi(buf);
        }
        pclose(fp);
    }

    wifi_hal_dbg_print("%s:%d EDPD Power control is %s!!! \n", __func__, __LINE__, (edpd_status ? "enabled" : "disabled"));

    return edpd_status;
}

/**
 * @brief API to export GPIO Pin.
 *
 * @param pin - GPIO pin number
 * @return int - RETURN_OK upon successful, RETURN_ERR upon error
 */
static int export_gpio(const int pin)
{
    int fd = open(GPIO_EXPORT_PATH, O_WRONLY);
    if (fd < 0)
    {
        wifi_hal_error_print("%s:%d  Unable to open GPIO export file", __func__, __LINE__);
        return RETURN_ERR;
    }
    char buffer[BUFLEN_128] = {0};
    int len = snprintf(buffer, sizeof(buffer), "%d", pin);
    if (write(fd, buffer, len) != len)
    {
        wifi_hal_error_print("%s:%d  Unable to export GPIO%d!!! \n", __func__, __LINE__, pin);
        close(fd);
        return RETURN_ERR;
    }
    close(fd);

    wifi_hal_dbg_print("%s:%d Exported GPIO %d!!!\n", __func__, __LINE__, pin);
    return RETURN_OK;
}

/**
 * @brief API to unexport GPIO Pin.
 *
 * @param pin - GPIO pin number
 * @return int - 0 upon successful, -1 upon error
 */
static int unexport_gpio(const int pin)
{
    int fd = open(GPIO_UNEXPORT_PATH, O_WRONLY);
    if (fd < 0)
    {
        wifi_hal_error_print("%s:%d  Unable to open GPIO unexport file \n", __func__, __LINE__);
        return RETURN_ERR;
    }
    char buffer[BUFLEN_128] = {0};
    int len = snprintf(buffer, sizeof(buffer), "%d", pin);
    if (write(fd, buffer, len) != len)
    {
        wifi_hal_error_print("%s:%d  Unable to unexport GPIO%d!!! \n", __func__, __LINE__,pin);
        close(fd);
        return RETURN_ERR;
    }
    close(fd);
    wifi_hal_dbg_print("%s:%d  Unexported GPIO %d!!!\n", __func__, __LINE__, pin);

    return RETURN_OK;
}
/**
 * @brief API to set GPIO Pin direction.
 *
 * @param pin - GPIO pin number
 * @param direction - GPIO direction either "out" or "in"
 * @return int - RETURN_OK upon successful, RETURN_ERR upon error
 */
static int set_gpio_direction(const int pin, const char *direction)
{
    char path[BUFLEN_128] = {0};
    snprintf(path, sizeof(path), GPIO_DIRECTION_PATH, pin);
    int fd = open(path, O_WRONLY);
    if (fd < 0)
    {
        perror("Unable to open GPIO direction file");
        return RETURN_ERR;
    }
    if (write(fd, direction, strlen(direction)) != (int)strlen(direction))
    {
        wifi_hal_error_print("%s:%d Unable to set GPIO direction \n", __func__, __LINE__);
        close(fd);
        return RETURN_ERR;
    }
    close(fd);
    wifi_hal_dbg_print("%s:%d Set GPIO %d direction to %s. \n", __func__, __LINE__, pin, direction);

    return RETURN_OK;
}

/**
 * @brief API to write value to gpio pin
 *
 * @param pin - GPIO pin number
 * @param value - value could be either 1 or 0
 * @return int - RETURN_OK upon successful, RETURN_ERR upon error
 */
static int write_gpio_value(int pin, int value)
{
    char path[BUFLEN_128] = {0};
    snprintf(path, sizeof(path), GPIO_VALUE_PATH, pin);
    int fd = open(path, O_WRONLY);
    if (fd < 0)
    {
        perror("Unable to open GPIO value file");
        return RETURN_ERR;
    }
    if (write(fd, value ? "1" : "0", 1) != 1)
    {
        wifi_hal_error_print("%s:%d Unable to write GPIO value \n", __func__, __LINE__);
        close(fd);
        return RETURN_ERR;
    }
    close(fd);
    wifi_hal_dbg_print("%s:%d Write value %d on GPIO %d \n", __func__, __LINE__, value, pin);
    return RETURN_OK;
}

/**
 * @brief Set the gpio configuration for eco mode
 *
 * @description Once we put the board in eco mode, we must need to disconnect
 * power from soc chip from wlan chip. Its using change GPIO configuration.
 * @param wl_idx  - Radio index
 * @param eco_pwr_down - Indicate power down or up radio
 * @return int - 0 on success , -1 on error
 */
int platform_set_gpio_config_for_ecomode(const int wl_idx, const bool eco_pwr_down)
{
    if (!check_edpdctl_enabled() && !check_dpd_feature_enabled())
    {
        wifi_hal_error_print("%s:%d  EDPD Feature control configuration NOT enabled\n", __func__, __LINE__);
        return -1;
    }

    int gpio_pin = (wl_idx == 0) ? GPIO_PIN_24G_RADIO : GPIO_PIN_5G_RADIO;
    int value = (eco_pwr_down) ? 1 : 0;
    int rc = 0;

    rc = export_gpio(gpio_pin);
    if (rc != RETURN_OK)
    {
        wifi_hal_error_print("%s:%d Failed to export gpio %d \n", __func__, __LINE__, gpio_pin);
        goto EXIT;
    }

    rc = set_gpio_direction(gpio_pin, GPIO_DIRECTION_OUT);
    if (rc != RETURN_OK)
    {
        wifi_hal_dbg_print("%s:%d Failed to set direction for gpio %d \n", __func__, __LINE__, gpio_pin);
        goto EXIT;
    }

    rc = write_gpio_value(gpio_pin, value);
    if (rc != RETURN_OK)
    {
        wifi_hal_error_print("%s:%d Failed to set value for gpio %d \n", __func__, __LINE__, gpio_pin);
        goto EXIT;
    }

    unexport_gpio(gpio_pin);

    wifi_hal_dbg_print("%s:%d For wl%d, configured the gpio to %s the PCIe interface \n", __func__, __LINE__, wl_idx, (eco_pwr_down ? "power down" : "power up"));
EXIT:
    return rc;
}

/**
 * @brief Set the ecomode for radio object
 *
 * @description To make enable or disable eco mode, we are using broadcom
 * single control wifi.sh script.
 * @param wl_idx  - Radio index
 * @param eco_pwr_down - Indicate power down or up radio
 * @return int - 0 on success , -1 on error
 */
int platform_set_ecomode_for_radio(const int wl_idx, const bool eco_pwr_down)
{
    if (!check_edpdctl_enabled() && !check_dpd_feature_enabled())
    {
        wifi_hal_error_print("%s:%d  EDPD Feature control configuration NOT enabled\n", __func__, __LINE__);
        return -1;
    }

    char cmd[BUFLEN_128] = {0};
    int rc = 0;

    /* Put radio into eco mode (power down) */
#ifdef DSPS_ENABLED
    if (eco_pwr_down)
        snprintf(cmd, sizeof(cmd), "sh %s dsps power_down wl%d",
                 ECOMODE_SCRIPT_FILE, wl_idx);
    else
        snprintf(cmd, sizeof(cmd), "sh %s dsps power_up wl%d",
                 ECOMODE_SCRIPT_FILE, wl_idx);
#else
    if (eco_pwr_down)
        snprintf(cmd, sizeof(cmd), "sh %s edpddn wl%d",
                 ECOMODE_SCRIPT_FILE, wl_idx);
    else
        snprintf(cmd, sizeof(cmd), "sh %s edpdup wl%d",
                 ECOMODE_SCRIPT_FILE, wl_idx);
#endif

    rc = system(cmd);
    if (rc == 0)
    {
        wifi_hal_dbg_print("%s:%d cmd [%s] successful \n", __func__, __LINE__, cmd);
    }
    else
    {
        wifi_hal_error_print("%s:%d cmd [%s] unsuccessful \n", __func__, __LINE__, cmd);
        return RETURN_ERR;
    }

    return RETURN_OK;
}
#endif // defined(ENABLED_EDPD)

int platform_set_txpower(void* priv, uint txpower)
{
    return 0;
}

int platform_set_offload_mode(void* priv, uint offload_mode)
{
    return RETURN_OK;
}

int platform_set_neighbor_report(uint index, uint add, mac_address_t mac)
{
    wifi_hal_info_print("%s:%d Enter %d\n", __func__, __LINE__,index);
    wifi_NeighborReport_t nbr_report;
    memcpy(nbr_report.bssid,mac,sizeof(mac_address_t));
    wifi_setNeighborReports(index,add, &nbr_report);

    return 0;
}
#if defined(_SR213_PRODUCT_REQ_)
#define SKY_VENDOR_OUI "DD0480721502"
int platform_get_vendor_oui(char *vendor_oui, int vendor_oui_len)
{
    if (NULL == vendor_oui) {
        wifi_hal_error_print("%s:%d  Invalid parameter \n", __func__, __LINE__);
        return -1;
    }
    strncpy(vendor_oui, SKY_VENDOR_OUI, vendor_oui_len - 1);

    return 0;
}
#else
int platform_get_vendor_oui(char *vendor_oui, int vendor_oui_len)
{
    return -1;
}
#endif /*_SR213_PRODUCT_REQ_ */

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXF10_PORT) || \
    defined(RDKB_ONE_WIFI_PROD) ||                                                              \
    ((defined(SCXER10_PORT) || defined(SKYSR213_PORT)) &&                                       \
        (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)))

typedef struct sta_list {
    mac_address_t *macs;
    unsigned int num;
} sta_list_t;

static int get_sta_list_handler(struct nl_msg *msg, void *arg)
{
    int rem_mac, i;
    struct nlattr *nlattr;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    static struct nla_policy sta_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_MAC] = { .type = NLA_BINARY },
        [RDK_VENDOR_ATTR_STA_NUM] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_LIST] = { .type = NLA_NESTED },
    };
    sta_list_t *sta_list = arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_stats_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
        sta_policy) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb_vendor[RDK_VENDOR_ATTR_STA_NUM] == NULL) {
        wifi_hal_stats_error_print("%s:%d STA number data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    sta_list->num = nla_get_u32(tb_vendor[RDK_VENDOR_ATTR_STA_NUM]);
    if (sta_list->num == 0) {
        sta_list->macs = NULL;
        return NL_SKIP;
    }

    sta_list->macs = calloc(sta_list->num, sizeof(mac_address_t));
    if (sta_list->macs == NULL) {
        wifi_hal_stats_error_print("%s:%d Memory allocation failed\n", __func__, __LINE__);
        goto error;
    }
    if (tb_vendor[RDK_VENDOR_ATTR_STA_LIST] == NULL) {
        wifi_hal_stats_error_print("%s:%d STA list data is missing\n", __func__, __LINE__);
        goto error;
    }

    i = 0;
    nla_for_each_nested(nlattr, tb_vendor[RDK_VENDOR_ATTR_STA_LIST], rem_mac) {
        if (i >= sta_list->num) {
            wifi_hal_stats_error_print("%s:%d STA list overflow\n", __func__, __LINE__);
            goto error;
        }

        if (nla_len(nlattr) != sizeof(mac_address_t)) {
            wifi_hal_stats_error_print("%s:%d Wrong MAC address len\n", __func__, __LINE__);
            goto error;
        }

        memcpy(sta_list->macs[i], nla_data(nlattr), sizeof(mac_address_t));

        i++;
    }

    if (i != sta_list->num) {
        wifi_hal_stats_error_print("%s:%d Failed to receive all stations\n", __func__, __LINE__);
        goto error;
    }

    return NL_SKIP;

error:
    if (sta_list->macs != NULL) {
        free(sta_list->macs);
        sta_list->macs = NULL;
    }
    sta_list->num = 0;
    return NL_SKIP;
}

static int get_sta_list(wifi_interface_info_t *interface, sta_list_t *sta_list)
{
    int ret;
    struct nl_msg *msg;

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_STATION_LIST);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    ret = nl80211_send_and_recv(msg, get_sta_list_handler, sta_list, NULL, NULL);
    if (ret) {
        wifi_hal_stats_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

static int standard_to_str(uint32_t standard, char *buf, size_t buf_size)
{
    char *std_str;

    switch (standard) {
        case RDK_VENDOR_NL80211_STANDARD_A: std_str = "a"; break;
        case RDK_VENDOR_NL80211_STANDARD_B: std_str = "b"; break;
        case RDK_VENDOR_NL80211_STANDARD_G: std_str = "g"; break;
        case RDK_VENDOR_NL80211_STANDARD_N: std_str = "n"; break;
        case RDK_VENDOR_NL80211_STANDARD_AC: std_str = "ac"; break;
        case RDK_VENDOR_NL80211_STANDARD_AD: std_str = "ad"; break;
        case RDK_VENDOR_NL80211_STANDARD_AX: std_str = "ax"; break;
#ifdef CONFIG_IEEE80211BE
        case RDK_VENDOR_NL80211_STANDARD_BE: std_str = "be"; break;
#endif /* CONFIG_IEEE80211BE */
        default: std_str = ""; break;
    }

    strncpy(buf, std_str, buf_size - 1);

    return 0;
}

static int bw_to_str(uint8_t bw, char *buf, size_t buf_size)
{
    char *bw_str;

    switch (bw) {
        case RDK_VENDOR_NL80211_CHAN_WIDTH_20: bw_str = "20"; break;
        case RDK_VENDOR_NL80211_CHAN_WIDTH_40: bw_str = "40"; break;
        case RDK_VENDOR_NL80211_CHAN_WIDTH_80: bw_str = "80"; break;
        case RDK_VENDOR_NL80211_CHAN_WIDTH_160: bw_str = "160"; break;
#ifdef CONFIG_IEEE80211BE
        case RDK_VENDOR_NL80211_CHAN_WIDTH_320: bw_str = "320"; break;
#endif /* CONFIG_IEEE80211BE */
        default: bw_str = ""; break;
    }

    strncpy(buf, bw_str, buf_size - 1);

    return 0;
}

static int get_sta_stats_handler(struct nl_msg *msg, void *arg)
{
    int i;
    struct nlattr *nlattr;
    struct nl80211_sta_flag_update *sta_flags;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    struct nlattr *tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    static struct nla_policy vendor_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_MAC] = { .type = NLA_BINARY, .minlen = ETHER_ADDR_LEN },
        [RDK_VENDOR_ATTR_STA_INFO] = { .type = NLA_NESTED },
    };
    static struct nla_policy sta_info_policy[RDK_VENDOR_ATTR_STA_INFO_MAX + 1] = {
        [RDK_VENDOR_ATTR_STA_INFO_STA_FLAGS] = { .type = NLA_BINARY,
            .minlen = sizeof(struct nl80211_sta_flag_update) },
        [RDK_VENDOR_ATTR_STA_INFO_RX_BITRATE_LAST] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_BITRATE_LAST] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_SIGNAL_AVG] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES_PERCENT] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_ACTIVE] = { .type = NLA_U8 },
        [RDK_VENDOR_ATTR_STA_INFO_OPER_STANDARD] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_OPER_CHANNEL_BW] = { .type = NLA_U8 },
        [RDK_VENDOR_ATTR_STA_INFO_SNR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_ACK] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_NO_ACK] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_BYTES64] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_RX_BYTES64] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MIN] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MAX] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_STA_INFO_ASSOC_NUM] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS64] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_RX_PACKETS64] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_ERRORS] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_RETRANSMIT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_FAILED_RETRIES] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_MULT_RETRIES] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_RATE_MAX] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_RX_RATE_MAX] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_STA_INFO_SPATIAL_STREAM_NUM] = { .type = NLA_U8 },
        [RDK_VENDOR_ATTR_STA_INFO_ACTIVE_SPATIAL_STREAM_NUM] = { .type = NLA_U8 },
        [RDK_VENDOR_ATTR_STA_INFO_TX_FRAMES] = {.type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_RX_RETRIES] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_RX_ERRORS] = {. type = NLA_U64 },
        [RDK_VENDOR_ATTR_STA_INFO_MLD_MAC] = {.type = NLA_BINARY, .minlen = ETHER_ADDR_LEN},
        [RDK_VENDOR_ATTR_STA_INFO_MLD_ENAB] = {.type = NLA_U8},
        [RDK_VENDOR_ATTR_STA_INFO_POWER_SAVE] = {.type = NLA_U8},
        [RDK_VENDOR_ATTR_STA_INFO_PS_SLEEP_TIME_MS] = {.type = NLA_U64},
    };
    wifi_associated_dev3_t *stats = arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_stats_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
        vendor_policy) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    for (i = 0; i <= RDK_VENDOR_ATTR_MAX; i++) {
        if (vendor_policy[i].type != 0 && tb_vendor[i] == NULL) {
            wifi_hal_stats_error_print("%s:%d Vendor attribute %d is missing\n", __func__,
                __LINE__, i);
            return NL_SKIP;
        }
    }

    memcpy(stats->cli_MACAddress, nla_data(tb_vendor[RDK_VENDOR_ATTR_MAC]),
        nla_len(tb_vendor[RDK_VENDOR_ATTR_MAC]));

    if (nla_parse_nested(tb_sta_info, RDK_VENDOR_ATTR_STA_INFO_MAX,
        tb_vendor[RDK_VENDOR_ATTR_STA_INFO], sta_info_policy)) {
        wifi_hal_stats_error_print("%s:%d Failed to parse sta info attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_STA_FLAGS]) {
        sta_flags = nla_data(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_STA_FLAGS]);
        stats->cli_AuthenticationState = sta_flags->mask & (1 << NL80211_STA_FLAG_AUTHORIZED) &&
            sta_flags->set & (1 << NL80211_STA_FLAG_AUTHORIZED);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_BITRATE_LAST]) {
        stats->cli_LastDataUplinkRate =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_BITRATE_LAST]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_BITRATE_LAST]) {
        stats->cli_LastDataDownlinkRate =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_BITRATE_LAST]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_AVG]) {
        stats->cli_RSSI = nla_get_s32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_AVG]);
        stats->cli_SignalStrength = stats->cli_RSSI;
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MIN]) {
        stats->cli_MinRSSI = nla_get_s32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MIN]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MAX]) {
        stats->cli_MaxRSSI = nla_get_s32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SIGNAL_MAX]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES_PERCENT]) {
        stats->cli_Retransmissions =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES_PERCENT]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ACTIVE]) {
        stats->cli_Active = nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ACTIVE]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_OPER_STANDARD]) {
        standard_to_str(nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_OPER_STANDARD]),
            stats->cli_OperatingStandard, sizeof(stats->cli_OperatingStandard));
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_OPER_CHANNEL_BW]) {
        bw_to_str(nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_OPER_CHANNEL_BW]),
            stats->cli_OperatingChannelBandwidth, sizeof(stats->cli_OperatingChannelBandwidth));
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SNR]) {
        stats->cli_SNR = nla_get_s32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SNR]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_ACK]) {
        stats->cli_DataFramesSentAck =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_ACK]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_NO_ACK]) {
        stats->cli_DataFramesSentNoAck =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS_NO_ACK]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_BYTES64]) {
        stats->cli_BytesSent = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_BYTES64]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_BYTES64]) {
        stats->cli_BytesReceived = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_BYTES64]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_AUTH_FAILS]) {
        stats->cli_AuthenticationFailures =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_AUTH_FAILS]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ASSOC_NUM]) {
        stats->cli_Associations = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ASSOC_NUM]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS64]) {
        stats->cli_PacketsSent = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_PACKETS64]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_PACKETS64]) {
        stats->cli_PacketsReceived =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_PACKETS64]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_ERRORS]) {
        stats->cli_ErrorsSent =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_ERRORS]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRANSMIT]) {
        stats->cli_RetransCount =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRANSMIT]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_FAILED_RETRIES]) {
        stats->cli_FailedRetransCount =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_FAILED_RETRIES]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES]) {
        stats->cli_RetryCount = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RETRIES]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_MULT_RETRIES]) {
        stats->cli_MultipleRetryCount =
            nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_MULT_RETRIES]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RATE_MAX]) {
        stats->cli_MaxDownlinkRate =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_RATE_MAX]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_RATE_MAX]) {
        stats->cli_MaxUplinkRate =
            nla_get_u32(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_RATE_MAX]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SPATIAL_STREAM_NUM]) {
        stats->cli_capableNumSpatialStreams =
            nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_SPATIAL_STREAM_NUM]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ACTIVE_SPATIAL_STREAM_NUM]) {
        stats->cli_activeNumSpatialStreams =
            nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_ACTIVE_SPATIAL_STREAM_NUM]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_FRAMES]) {
        stats->cli_TxFrames = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_TX_FRAMES]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_RETRIES]) {
        stats->cli_RxRetries = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_RETRIES]);
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_ERRORS]) {
        stats->cli_RxErrors = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_RX_ERRORS]);
    }

    if(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MLD_ENAB]) {
        stats->cli_MLDEnable = nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MLD_ENAB]);
    } else {
        stats->cli_MLDEnable = 0;
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MLD_MAC]) {
        memcpy(stats->cli_MLDAddr, nla_data(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MLD_MAC]),
               nla_len(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_MLD_MAC]));
    } else {
        memset(stats->cli_MLDAddr, 0, sizeof(stats->cli_MLDAddr));
    }
    
    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_POWER_SAVE]) {
        stats->cli_PowerSaveMode = nla_get_u8(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_POWER_SAVE]);
    } else {
        stats->cli_PowerSaveMode = 0;
    }

    if (tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_PS_SLEEP_TIME_MS]) {
        stats->cli_sleepTime = nla_get_u64(tb_sta_info[RDK_VENDOR_ATTR_STA_INFO_PS_SLEEP_TIME_MS]);
    } else {
        stats->cli_sleepTime = 0;
    }


    wifi_hal_stats_dbg_print("%s:%d cli_DataFramesSentAck: %lu cli_DataFramesSentNoAck: %lu cli_PacketsSent: %lu cli_BytesSent: %lu activeNumSpatialStreams: %u cli_capableNumSpatialStreams: %u\n", __func__, __LINE__, 
            stats->cli_DataFramesSentAck, stats->cli_DataFramesSentNoAck,
           stats->cli_PacketsSent, stats->cli_BytesSent, stats->cli_activeNumSpatialStreams, stats->cli_capableNumSpatialStreams);

    /*
     * Assume the default packet size for wifi blaster is 1470
     * Sometimes when the AP is just up, the cli_BytesSent
     * is very low as just a couple of frames have been sent and not real data.
     * In this case (cli_BytesSent / WIFI_BLASTER_DEFAULT_PKTSIZE)
     * will be 1 or 2 or another low value which is in fact lower than
     * cli_PacketsSent.
     */

    stats->cli_DataFramesSentNoAck = stats->cli_FailedRetransCount;
    if (((stats->cli_BytesSent / WIFI_BLASTER_DEFAULT_PKTSIZE) < stats->cli_PacketsSent)) {
        stats->cli_DataFramesSentAck = stats->cli_PacketsSent - stats->cli_DataFramesSentNoAck;
    } else {
        stats->cli_DataFramesSentAck = (stats->cli_BytesSent / WIFI_BLASTER_DEFAULT_PKTSIZE) -
                          stats->cli_DataFramesSentNoAck;
    }
    stats->cli_PacketsSent = stats->cli_DataFramesSentAck + stats->cli_DataFramesSentNoAck;

    wifi_hal_stats_dbg_print("%s:%d cli_DataFramesSentAck: %lu cli_DataFramesSentNoAck: %lu cli_PacketsSent: %lu cli_BytesSent: %lu cli_PowerSaveMode=%d cli_sleepTime: %lu\n", __func__, __LINE__, 
            stats->cli_DataFramesSentAck, stats->cli_DataFramesSentNoAck,
            stats->cli_PacketsSent, stats->cli_BytesSent, stats->cli_PowerSaveMode,stats->cli_sleepTime);

    return NL_SKIP;
}

static int get_sta_stats(wifi_interface_info_t *interface, mac_address_t mac,
    wifi_associated_dev3_t *stats)
{
    struct nl_msg *msg;
    struct nlattr *nlattr;
    int ret = RETURN_ERR;

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_STATION);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    nlattr = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA);
    if (nla_put(msg, RDK_VENDOR_ATTR_MAC, ETHER_ADDR_LEN, mac) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to put mac address\n", __func__, __LINE__);
        nlmsg_free(msg);
        return RETURN_ERR;
    }
    nla_nest_end(msg, nlattr);

    ret = nl80211_send_and_recv(msg, get_sta_stats_handler, stats, NULL, NULL);
    if (ret) {
        wifi_hal_stats_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return ret;
}

INT wifi_getApAssociatedDeviceDiagnosticResult3(INT apIndex,
    wifi_associated_dev3_t **associated_dev_array, UINT *output_array_size)
{
    int ret;
    unsigned int i;
    sta_list_t sta_list = {};
    wifi_interface_info_t *interface;

    interface = get_interface_by_vap_index(apIndex);
    if (interface == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to get interface for index %d\n", __func__, __LINE__,
            apIndex);
        return RETURN_ERR;
    }

    ret = get_sta_list(interface, &sta_list);
    if (ret != RETURN_OK) {
        wifi_hal_stats_error_print("%s:%d Failed to get sta list\n", __func__, __LINE__);
        goto exit;
    }

    *associated_dev_array = sta_list.num ?
        calloc(sta_list.num, sizeof(wifi_associated_dev3_t)) : NULL;
    *output_array_size = sta_list.num;

    for (i = 0; i < sta_list.num; i++) {
        ret = get_sta_stats(interface, sta_list.macs[i], &(*associated_dev_array)[i]);
        if (ret != RETURN_OK) {
            wifi_hal_stats_error_print("%s:%d Failed to get sta stats\n", __func__, __LINE__);
            free(*associated_dev_array);
            *associated_dev_array = NULL;
            *output_array_size = 0;
            goto exit;
        }
    }

exit:
    free(sta_list.macs);
    return ret;
}

static int get_channel_stats_handler(struct nl_msg *msg, void *arg)
{
    int i, rem;
    unsigned int freq;
    unsigned char channel;
    struct nlattr *nlattr;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    struct nlattr *survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_MAX + 1];
    static struct nla_policy vendor_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_SURVEY_INFO] = { .type = NLA_NESTED },
    };
    static struct nla_policy survey_policy[RDK_VENDOR_ATTR_SURVEY_INFO_MAX + 1] = {
        [RDK_VENDOR_ATTR_SURVEY_INFO_FREQUENCY] = { .type = NLA_U32 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_NOISE] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_RADAR_NOISE] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_MAX_RSSI] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_NON_80211_NOISE] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_CHAN_UTIL] = { .type = NLA_U8 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_ACTIVE] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_TX] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_RX] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_RX_SELF] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_SURVEY_INFO_TIME_EXT_BUSY] = { .type = NLA_U64 },
    };
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    channel_stats_arr_t *stats = (channel_stats_arr_t *)arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
        NULL) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_stats_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
        vendor_policy) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb_vendor[RDK_VENDOR_ATTR_SURVEY_INFO] == NULL) {
        wifi_hal_stats_error_print("%s:%d Survey info attribute is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nla_for_each_nested(nlattr, tb_vendor[RDK_VENDOR_ATTR_SURVEY_INFO], rem) {

        if (nla_parse(survey_info, RDK_VENDOR_ATTR_SURVEY_INFO_MAX, nla_data(nlattr),
            nla_len(nlattr), survey_policy)) {
            wifi_hal_stats_error_print("%s:%d: Failed to parse survey info attibutes\n", __func__,
                __LINE__);
            return NL_SKIP;
        }

        for (i = 0; i <= RDK_VENDOR_ATTR_SURVEY_INFO_MAX; i++) {
            if (survey_policy[i].type != 0 && survey_info[i] == NULL) {
                wifi_hal_stats_error_print("%s:%d Survey info attribute %d is missing\n", __func__,
                    __LINE__, i);
                return NL_SKIP;
            }
        }

        freq = nla_get_u32(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_FREQUENCY]);
        if (ieee80211_freq_to_chan(freq, &channel) == NUM_HOSTAPD_MODES) {
            wifi_hal_stats_error_print("%s:%d Failed to convert frequency %u to channel\n", __func__,
                __LINE__, freq);
            return NL_SKIP;
        }

        for (i = 0; i < stats->arr_size && stats->arr[i].ch_number != channel; i++);
        if (i == stats->arr_size) {
            continue;
        }

        stats->arr[i].ch_noise =
            nla_get_s32(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_NOISE]);
        stats->arr[i].ch_radar_noise =
            nla_get_s32(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_RADAR_NOISE]);
        stats->arr[i].ch_max_80211_rssi =
            nla_get_s32(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_MAX_RSSI]);
        stats->arr[i].ch_non_80211_noise =
            nla_get_s32(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_NON_80211_NOISE]);
        stats->arr[i].ch_utilization =
            nla_get_u8(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_CHAN_UTIL]);
        stats->arr[i].ch_utilization_total =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_ACTIVE]);
        stats->arr[i].ch_utilization_busy =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY]);
        stats->arr[i].ch_utilization_busy_tx =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_TX]);
        stats->arr[i].ch_utilization_busy_rx =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_RX]);
        stats->arr[i].ch_utilization_busy_self =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_BUSY_RX_SELF]);
        stats->arr[i].ch_utilization_busy_ext =
            nla_get_u64(survey_info[RDK_VENDOR_ATTR_SURVEY_INFO_TIME_EXT_BUSY]);
    }

    return NL_SKIP;
}

static int get_channel_stats(wifi_interface_info_t *interface,
    wifi_channelStats_t *channel_stats_arr, int channel_stats_arr_size)
{
    struct nl_msg *msg;
    int ret = RETURN_ERR;
    channel_stats_arr_t stats = { .arr = channel_stats_arr, .arr_size = channel_stats_arr_size };

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_SURVEY);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    ret = nl80211_send_and_recv(msg, get_channel_stats_handler, &stats, NULL, NULL);
    if (ret) {
        wifi_hal_stats_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

INT wifi_getRadioChannelStats(INT radioIndex, wifi_channelStats_t *input_output_channelStats_array,
    INT array_size)
{
    wifi_radio_info_t *radio;
    wifi_interface_info_t *interface;

    wifi_hal_stats_dbg_print("%s:%d: Get radio stats for index: %d\n", __func__, __LINE__,
        radioIndex);

    radio = get_radio_by_rdk_index(radioIndex);
    if (radio == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to get radio for index: %d\n", __func__, __LINE__,
            radioIndex);
        return RETURN_ERR;
    }

    interface = get_primary_interface(radio);
    if (interface == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to get interface for radio index: %d\n", __func__,
            __LINE__, radioIndex);
        return RETURN_ERR;
    }
    if (get_channel_stats(interface, input_output_channelStats_array, array_size)) {
        wifi_hal_stats_error_print("%s:%d: Failed to get channel stats for radio index: %d\n", __func__,
            __LINE__, radioIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

static int get_radio_diag_handler(struct nl_msg *msg, void *arg)
{
    int i;
    struct nlattr *nlattr;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    struct nlattr *tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    static struct nla_policy vendor_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_RADIO_INFO] = { .type = NLA_NESTED },
    };
    static struct nla_policy radio_diag_policy[RDK_VENDOR_ATTR_RADIO_INFO_MAX + 1] = {
        [RDK_VENDOR_ATTR_RADIO_INFO_BYTES_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_BYTES_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_ERRORS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_ERRORS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_DISCARD_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_DISCARD_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_PLCP_ERRORS_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_FCS_ERRORS_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_INVALID_MAC_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_OTHER_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_NOISE_FLOOR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_CHANNEL_UTILIZATION] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_RADIO_INFO_ACTIVITY_FACTOR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_CARRIERSENSE_THRESHOLD] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_RETRANSMISSION] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_MAX_NOISE_FLOOR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_MIN_NOISE_FLOOR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_MEDIAN_NOISE_FLOOR] = { .type = NLA_S32 },
        [RDK_VENDOR_ATTR_RADIO_INFO_STATS_START_TIME] = { .type = NLA_U64 },
    };
    wifi_radioTrafficStats2_t *radioTrafficStats = arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL) <
        0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_stats_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
            vendor_policy) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    for (i = 0; i <= RDK_VENDOR_ATTR_MAX; i++) {
        if (vendor_policy[i].type != 0 && tb_vendor[i] == NULL) {
            wifi_hal_stats_error_print("%s:%d Vendor attribute %d is missing\n", __func__, __LINE__, i);
            return NL_SKIP;
        }
    }

    if (nla_parse_nested(tb_radio_info, RDK_VENDOR_ATTR_RADIO_INFO_MAX,
            tb_vendor[RDK_VENDOR_ATTR_RADIO_INFO], radio_diag_policy)) {
        wifi_hal_stats_error_print("%s:%d Failed to parse radio info attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    for (i = 0; i <= RDK_VENDOR_ATTR_RADIO_INFO_MAX; i++) {
        if (radio_diag_policy[i].type != 0 && tb_radio_info[i] == NULL) {
            wifi_hal_stats_error_print("%s:%d radio info attribute %d is missing\n", __func__, __LINE__,
                i);
            return NL_SKIP;
        }
    }

    radioTrafficStats->radio_BytesSent = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_BYTES_SENT]);
    radioTrafficStats->radio_BytesReceived = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_BYTES_RECEIVED]);
    radioTrafficStats->radio_PacketsSent = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_SENT]);
    radioTrafficStats->radio_PacketsReceived = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_RECEIVED]);
    radioTrafficStats->radio_ErrorsSent = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_ERRORS_SENT]);
    radioTrafficStats->radio_ErrorsReceived = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_ERRORS_RECEIVED]);
    radioTrafficStats->radio_DiscardPacketsSent = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_DISCARD_PACKETS_SENT]);
    radioTrafficStats->radio_DiscardPacketsReceived = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_DISCARD_PACKETS_RECEIVED]);
    radioTrafficStats->radio_PLCPErrorCount = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_PLCP_ERRORS_COUNT]);
    radioTrafficStats->radio_FCSErrorCount = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_FCS_ERRORS_COUNT]);
    radioTrafficStats->radio_InvalidMACCount = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_INVALID_MAC_COUNT]);
    radioTrafficStats->radio_PacketsOtherReceived = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_PACKETS_OTHER_RECEIVED]);
    radioTrafficStats->radio_NoiseFloor = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_NOISE_FLOOR]);
    radioTrafficStats->radio_ChannelUtilization = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_CHANNEL_UTILIZATION]);
    radioTrafficStats->radio_ActivityFactor = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_ACTIVITY_FACTOR]);
    radioTrafficStats->radio_CarrierSenseThreshold_Exceeded = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_CARRIERSENSE_THRESHOLD]);
    radioTrafficStats->radio_RetransmissionMetirc = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_RETRANSMISSION]);
    radioTrafficStats->radio_MaximumNoiseFloorOnChannel = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_MAX_NOISE_FLOOR]);
    radioTrafficStats->radio_MinimumNoiseFloorOnChannel = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_MIN_NOISE_FLOOR]);
    radioTrafficStats->radio_MedianNoiseFloorOnChannel = nla_get_s32(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_MEDIAN_NOISE_FLOOR]);
    radioTrafficStats->radio_StatisticsStartTime = nla_get_u64(
        tb_radio_info[RDK_VENDOR_ATTR_RADIO_INFO_STATS_START_TIME]);

    wifi_hal_stats_dbg_print(
        "%s:%d radio_BytesSent %lu radio_BytesReceived %lu radio_PacketsSent %lu "
        "radio_PacketsReceived %lu radio_ErrorsSent %lu radio_ErrorsReceived %lu "
        "radio_DiscardPacketsSent %lu radio_DiscardPacketsReceived %lu radio_PLCPErrorCount %lu "
        "radio_FCSErrorCount %lu radio_InvalidMACCount %lu radio_PacketsOtherReceived %lu "
        "radio_NoiseFloor %d radio_ChannelUtilization %lu radio_ActivityFactor %d "
        "radio_CarrierSenseThreshold_Exceeded %d radio_RetransmissionMetirc %d, "
        "radio_MaximumNoiseFloorOnChannel %d radio_MinimumNoiseFloorOnChannel %d "
        "radio_MedianNoiseFloorOnChannel %d radio_StatisticsStartTime %lu",
        __func__, __LINE__, radioTrafficStats->radio_BytesSent,
        radioTrafficStats->radio_BytesReceived, radioTrafficStats->radio_PacketsSent,
        radioTrafficStats->radio_PacketsReceived, radioTrafficStats->radio_ErrorsSent,
        radioTrafficStats->radio_ErrorsReceived, radioTrafficStats->radio_DiscardPacketsSent,
        radioTrafficStats->radio_DiscardPacketsReceived, radioTrafficStats->radio_PLCPErrorCount,
        radioTrafficStats->radio_FCSErrorCount, radioTrafficStats->radio_InvalidMACCount,
        radioTrafficStats->radio_PacketsOtherReceived, radioTrafficStats->radio_NoiseFloor,
        radioTrafficStats->radio_ChannelUtilization, radioTrafficStats->radio_ActivityFactor,
        radioTrafficStats->radio_CarrierSenseThreshold_Exceeded,
        radioTrafficStats->radio_RetransmissionMetirc,
        radioTrafficStats->radio_MaximumNoiseFloorOnChannel,
        radioTrafficStats->radio_MinimumNoiseFloorOnChannel,
        radioTrafficStats->radio_MedianNoiseFloorOnChannel,
        radioTrafficStats->radio_StatisticsStartTime);
    return NL_SKIP;
}

static int get_radio_diagnostics(wifi_interface_info_t *interface,
    wifi_radioTrafficStats2_t *radioTrafficStats)
{
    struct nl_msg *msg;
    int ret = RETURN_ERR;

    wifi_hal_stats_dbg_print("%s:%d Entering\n", __func__, __LINE__);
    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_RADIO_INFO);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    ret = nl80211_send_and_recv(msg, get_radio_diag_handler, radioTrafficStats, NULL, NULL);
    if (ret) {
        wifi_hal_stats_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

INT wifi_getRadioTrafficStats2(INT radioIndex, wifi_radioTrafficStats2_t *radioTrafficStats)
{
    wifi_radio_info_t *radio;
    wifi_interface_info_t *interface;

    wifi_hal_stats_dbg_print("%s:%d: Get radio traffic stats for index: %d\n", __func__, __LINE__,
        radioIndex);

    radio = get_radio_by_rdk_index(radioIndex);
    if (radio == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to get radio for index: %d\n", __func__, __LINE__,
            radioIndex);
        return RETURN_ERR;
    }

    interface = get_primary_interface(radio);
    if (interface == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to get interface for radio index: %d\n", __func__,
            __LINE__, radioIndex);
        return RETURN_ERR;
    }
    if (get_radio_diagnostics(interface, radioTrafficStats)) {
        wifi_hal_stats_error_print("%s:%d: Failed to get radio diagnostics stats for radio index: %d\n",
            __func__, __LINE__, radioIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

/*
 * rdk_nl80211_hal.h defines RDK_VENDOR_NL80211_SUBCMD_GET_VAP_INFO as a macro once the driver
 * supports the command. With an older driver header nothing is defined here, so the existing
 * provider of wifi_getSSIDTrafficStats2(), if any, stays in use.
 */
#ifdef RDK_VENDOR_NL80211_SUBCMD_GET_VAP_INFO
typedef struct {
    wifi_ssidTrafficStats2_t *stats;
    bool valid;
} vap_traffic_stats_ctx_t;

static const struct {
    int attr;
    size_t offset;
} vap_traffic_stats_map[] = {
    { RDK_VENDOR_ATTR_VAP_INFO_BYTES_SENT,                     offsetof(wifi_ssidTrafficStats2_t, ssid_BytesSent)                },
    { RDK_VENDOR_ATTR_VAP_INFO_BYTES_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_BytesReceived)            },
    { RDK_VENDOR_ATTR_VAP_INFO_PACKETS_SENT,                   offsetof(wifi_ssidTrafficStats2_t, ssid_PacketsSent)              },
    { RDK_VENDOR_ATTR_VAP_INFO_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_PacketsReceived)          },
    { RDK_VENDOR_ATTR_VAP_INFO_RETRANS_COUNT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_RetransCount)             },
    { RDK_VENDOR_ATTR_VAP_INFO_FAILED_RETRANS_COUNT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_FailedRetransCount)       },
    { RDK_VENDOR_ATTR_VAP_INFO_RETRY_COUNT,                    offsetof(wifi_ssidTrafficStats2_t, ssid_RetryCount)               },
    { RDK_VENDOR_ATTR_VAP_INFO_MULTIPLE_RETRY_COUNT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_MultipleRetryCount)       },
    { RDK_VENDOR_ATTR_VAP_INFO_ACK_FAILURE_COUNT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_ACKFailureCount)          },
    { RDK_VENDOR_ATTR_VAP_INFO_AGGREGATED_PACKET_COUNT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_AggregatedPacketCount)    },
    { RDK_VENDOR_ATTR_VAP_INFO_ERRORS_SENT,                    offsetof(wifi_ssidTrafficStats2_t, ssid_ErrorsSent)               },
    { RDK_VENDOR_ATTR_VAP_INFO_ERRORS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_ErrorsReceived)           },
    { RDK_VENDOR_ATTR_VAP_INFO_UNICAST_PACKETS_SENT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_UnicastPacketsSent)       },
    { RDK_VENDOR_ATTR_VAP_INFO_UNICAST_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_UnicastPacketsReceived)   },
    { RDK_VENDOR_ATTR_VAP_INFO_DISCARD_PACKETS_SENT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_DiscardedPacketsSent)     },
    { RDK_VENDOR_ATTR_VAP_INFO_DISCARD_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_DiscardedPacketsReceived) },
    { RDK_VENDOR_ATTR_VAP_INFO_MULTICAST_PACKETS_SENT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_MulticastPacketsSent)     },
    { RDK_VENDOR_ATTR_VAP_INFO_MULTICAST_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_MulticastPacketsReceived) },
    { RDK_VENDOR_ATTR_VAP_INFO_BROADCAST_PACKETS_SENT,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_BroadcastPacketsSent)     },
    { RDK_VENDOR_ATTR_VAP_INFO_BROADCAST_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_BroadcastPacketsRecevied) },
    { RDK_VENDOR_ATTR_VAP_INFO_UNKNOWN_PROTO_PACKETS_RECEIVED,
     offsetof(wifi_ssidTrafficStats2_t,                                                           ssid_UnknownPacketsReceived)   },
};

static int get_vap_traffic_stats_handler(struct nl_msg *msg, void *arg)
{
    size_t i;
    struct nlattr *nlattr;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *tb_vendor[RDK_VENDOR_ATTR_MAX + 1];
    struct nlattr *tb_vap_info[RDK_VENDOR_ATTR_VAP_INFO_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    static struct nla_policy vendor_policy[RDK_VENDOR_ATTR_MAX + 1] = {
        [RDK_VENDOR_ATTR_VAP_INFO] = { .type = NLA_NESTED },
    };
    static struct nla_policy vap_info_policy[RDK_VENDOR_ATTR_VAP_INFO_MAX + 1] = {
        [RDK_VENDOR_ATTR_VAP_INFO_BYTES_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_BYTES_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_RETRANS_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_FAILED_RETRANS_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_RETRY_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_MULTIPLE_RETRY_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_ACK_FAILURE_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_AGGREGATED_PACKET_COUNT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_ERRORS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_ERRORS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_UNICAST_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_UNICAST_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_DISCARD_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_DISCARD_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_MULTICAST_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_MULTICAST_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_BROADCAST_PACKETS_SENT] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_BROADCAST_PACKETS_RECEIVED] = { .type = NLA_U64 },
        [RDK_VENDOR_ATTR_VAP_INFO_UNKNOWN_PROTO_PACKETS_RECEIVED] = { .type = NLA_U64 },
    };
    vap_traffic_stats_ctx_t *ctx = arg;

    if (nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL) <
        0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor data\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb[NL80211_ATTR_VENDOR_DATA] == NULL) {
        wifi_hal_stats_error_print("%s:%d Vendor data is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    nlattr = tb[NL80211_ATTR_VENDOR_DATA];
    if (nla_parse(tb_vendor, RDK_VENDOR_ATTR_MAX, nla_data(nlattr), nla_len(nlattr),
            vendor_policy) < 0) {
        wifi_hal_stats_error_print("%s:%d Failed to parse vendor attribute\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (tb_vendor[RDK_VENDOR_ATTR_VAP_INFO] == NULL) {
        wifi_hal_stats_error_print("%s:%d VAP info attribute is missing\n", __func__, __LINE__);
        return NL_SKIP;
    }

    if (nla_parse_nested(tb_vap_info, RDK_VENDOR_ATTR_VAP_INFO_MAX,
            tb_vendor[RDK_VENDOR_ATTR_VAP_INFO], vap_info_policy)) {
        wifi_hal_stats_error_print("%s:%d Failed to parse VAP info attribute\n", __func__,
            __LINE__);
        return NL_SKIP;
    }

    /* A reply that lacks a counter is rejected, so a missing counter is never reported as 0 */
    for (i = 0; i < ARRAY_SZ(vap_traffic_stats_map); i++) {
        if (tb_vap_info[vap_traffic_stats_map[i].attr] == NULL) {
            wifi_hal_stats_error_print("%s:%d VAP info attribute %d is missing\n", __func__,
                __LINE__, vap_traffic_stats_map[i].attr);
            return NL_SKIP;
        }
    }

    for (i = 0; i < ARRAY_SZ(vap_traffic_stats_map); i++) {
        *(ULONG *)((char *)ctx->stats + vap_traffic_stats_map[i].offset) = (ULONG)nla_get_u64(
            tb_vap_info[vap_traffic_stats_map[i].attr]);
    }
    ctx->valid = true;

    wifi_hal_stats_dbg_print(
        "%s:%d ssid_BytesSent %lu ssid_BytesReceived %lu ssid_PacketsSent %lu "
        "ssid_PacketsReceived %lu ssid_ErrorsSent %lu ssid_ErrorsReceived %lu "
        "ssid_RetransCount %lu ssid_RetryCount %lu ssid_UnicastPacketsSent %lu "
        "ssid_MulticastPacketsSent %lu ssid_BroadcastPacketsSent %lu\n",
        __func__, __LINE__, ctx->stats->ssid_BytesSent, ctx->stats->ssid_BytesReceived,
        ctx->stats->ssid_PacketsSent, ctx->stats->ssid_PacketsReceived, ctx->stats->ssid_ErrorsSent,
        ctx->stats->ssid_ErrorsReceived, ctx->stats->ssid_RetransCount, ctx->stats->ssid_RetryCount,
        ctx->stats->ssid_UnicastPacketsSent, ctx->stats->ssid_MulticastPacketsSent,
        ctx->stats->ssid_BroadcastPacketsSent);
    return NL_SKIP;
}

static int get_vap_traffic_stats(wifi_interface_info_t *interface,
    wifi_ssidTrafficStats2_t *ssidTrafficStats)
{
    struct nl_msg *msg;
    vap_traffic_stats_ctx_t ctx = { .stats = ssidTrafficStats, .valid = false };

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
        RDK_VENDOR_NL80211_SUBCMD_GET_VAP_INFO);
    if (msg == NULL) {
        wifi_hal_stats_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (nl80211_send_and_recv(msg, get_vap_traffic_stats_handler, &ctx, NULL, NULL)) {
        wifi_hal_stats_error_print("%s:%d Failed to send NL message\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (!ctx.valid) {
        wifi_hal_stats_error_print("%s:%d No valid VAP info in the reply\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

INT wifi_getSSIDTrafficStats2(INT ssidIndex, wifi_ssidTrafficStats2_t *output_struct)
{
    wifi_interface_info_t *interface;

    wifi_hal_stats_dbg_print("%s:%d: Get SSID traffic stats for index: %d\n", __func__, __LINE__,
        ssidIndex);

    if (output_struct == NULL) {
        wifi_hal_stats_error_print("%s:%d: NULL output for index: %d\n", __func__, __LINE__,
            ssidIndex);
        return RETURN_ERR;
    }

    interface = get_interface_by_vap_index((unsigned int)ssidIndex);
    if (interface == NULL) {
        wifi_hal_stats_error_print("%s:%d: Failed to get interface for vap index: %d\n", __func__,
            __LINE__, ssidIndex);
        return RETURN_ERR;
    }

    memset(output_struct, 0, sizeof(*output_struct));
    if (get_vap_traffic_stats(interface, output_struct)) {
        wifi_hal_stats_error_print("%s:%d: Failed to get SSID traffic stats for vap index: %d\n",
            __func__, __LINE__, ssidIndex);
        memset(output_struct, 0, sizeof(*output_struct));
        return RETURN_ERR;
    }

    return RETURN_OK;
}
#endif /* RDK_VENDOR_NL80211_SUBCMD_GET_VAP_INFO */

static int set_ap_pwr(wifi_interface_info_t *interface, INT *power)
{
    struct nlattr *nlattr;
    struct nl_msg *msg;
    int ret = RETURN_ERR;

    msg = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0,
                                     OUI_COMCAST,
                                     RDK_VENDOR_NL80211_SUBCMD_SET_MGT_FRAME_PWR);

    if (msg == NULL) {
        wifi_hal_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    nlattr = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA);

    if (nla_put(msg, RDK_VENDOR_ATTR_MGT_FRAME_PWR_LEVEL, sizeof(*power), power) < 0) {
        wifi_hal_error_print("%s:%d Failed to put AP power\n", __func__, __LINE__);
        nlmsg_free(msg);
        return RETURN_ERR;
    }
    nla_nest_end(msg, nlattr);

    ret = nl80211_send_and_recv(msg, NULL, power, NULL, NULL);

    if (ret) {
        wifi_hal_error_print("%s:%d Failed to send NL message: %d (%s)\n", __func__, __LINE__, ret, strerror(-ret));
        return RETURN_ERR;
    }

    return RETURN_OK;
}

INT wifi_setApManagementFramePowerControl(INT apIndex, INT dBm)
{
    wifi_interface_info_t *interface;

    wifi_hal_dbg_print("%s:%d: Set AP management frame for index: %d\n", __func__, __LINE__,
        apIndex);

    interface = get_interface_by_vap_index(apIndex);
    if (interface == NULL) {
        wifi_hal_error_print("%s:%d: Failed to get interface for ap index: %d\n", __func__,
            __LINE__, apIndex);
        return RETURN_ERR;
    }
    if (set_ap_pwr(interface, &dBm)) {
        wifi_hal_error_print("%s:%d: Failed to set ap power for ap index: %d\n", __func__,
            __LINE__, apIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

INT wifi_getRadioTransmitPower(INT radioIndex, ULONG *tx_power)
{
    return wifi_hal_getRadioTransmitPower(radioIndex, tx_power);
}

#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || SCXF10_PORT || RDKB_ONE_WIFI_PROD

int platform_set_dfs(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam)
{
    wifi_hal_info_print("%s:%d DfsEnabled:%u \n", __func__, __LINE__, operationParam->DfsEnabled);
    if (wifi_setRadioDfsEnable(index, operationParam->DfsEnabled) != RETURN_OK) {
        wifi_hal_error_print("%s:%d RadioDfsEnable Failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (wifi_applyRadioSettings(index) != RETURN_OK) {
        wifi_hal_error_print("%s:%d applyRadioSettings Failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(RDKB_ONE_WIFI_PROD) || \
    defined(XER2_PORT)

static int get_rates(char *ifname, int *rates, size_t rates_size, unsigned int *num_rates)
{
    wl_rateset_t rs;

    if (wl_ioctl(ifname, WLC_GET_CURR_RATESET, &rs, sizeof(wl_rateset_t)) < 0) {
        wifi_hal_error_print("%s:%d: failed to get rateset for %s, err %d (%s)\n", __func__,
            __LINE__, ifname, errno, strerror(errno));
        return RETURN_ERR;
    }

    if (rates_size < rs.count) {
        wifi_hal_error_print("%s:%d: rates size %zu is less than %u\n", __func__, __LINE__,
            rates_size, rs.count);
        rs.count = rates_size;
    }

    for (unsigned int i = 0; i < rs.count; i++) {
        // clear basic rate flag and convert 500 kbps to 100 kbps units
        rates[i] = (rs.rates[i] & 0x7f) * 5;
    }
    *num_rates = rs.count;

    return RETURN_OK;
}

static void platform_get_radio_caps_common(wifi_radio_info_t *radio,
    wifi_interface_info_t *interface)
{
    unsigned int num_rates;
    int rates[WL_MAXRATES_IN_SET];
    struct hostapd_iface *iface = &interface->u.ap.iface;

    if (get_rates(interface->name, rates, ARRAY_SZ(rates), &num_rates) != RETURN_OK) {
        wifi_hal_error_print("%s:%d: failed to get rates for %s\n", __func__, __LINE__,
            interface->name);
        return;
    }

    for (int i = 0; i < iface->num_hw_features; i++) {
        if (iface->hw_features[i].num_rates >= num_rates) {
            memcpy(iface->hw_features[i].rates, rates, num_rates * sizeof(rates[0]));
            iface->hw_features[i].num_rates = num_rates;
        }
    }
}

static void platform_get_radio_caps_2g(wifi_radio_info_t *radio, wifi_interface_info_t *interface)
{
    // Set values from driver beacon, NL values are not valid.
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    // SCS bit is not set in driver
    static const u8 ext_cap[] = { 0x85, 0x00, 0x08, 0x02, 0x01, 0x00, 0x40, 0x40, 0x00, 0x40,
        0x20 };
#endif // XB10_PORT || SCXER10_PORT || SCXF10_PORT
#if defined(TCHCBRV2_PORT)
    static const u8 ext_cap[] = { 0x85, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00,
        0x20 };
#endif // TCHCBRV2_PORT
#if defined(SKYSR213_PORT) || defined(XER2_PORT)
    static const u8 ext_cap[] = { 0x85, 0x00, 0x08, 0x82, 0x01, 0x00, 0x40, 0x40, 0x00, 0x40,
        0x20 };
#endif // SKYSR213_PORT || XER2_PORT
    static const u8 ht_mcs[16] = { 0xff, 0xff, 0xff, 0xff };
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(RDKB_ONE_WIFI_PROD) || defined(XER2_PORT)
    static const u8 he_mac_cap[HE_MAX_MAC_CAPAB_SIZE] = { 0x05, 0x00, 0x18, 0x12, 0x00, 0x10 };
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || SKYSR213_PORT || SCXF10_PORT || RDKB_ONE_WIFI_PROD
#if defined(TCHCBRV2_PORT)
    static const u8 he_mac_cap[HE_MAX_MAC_CAPAB_SIZE] = { 0x01, 0x00, 0x08, 0x12, 0x00, 0x10 };
#endif // TCHCBRV2_PORT
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(RDKB_ONE_WIFI_PROD) || defined(XER2_PORT)
    static const u8 he_mcs[HE_MAX_MCS_CAPAB_SIZE] = { 0xaa, 0xff, 0xaa, 0xff };
    static const u8 he_ppet[HE_MAX_PPET_CAPAB_SIZE] = { 0x1b, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71 };
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT ||
       // SKYSR213_PORT || SCXF10_PORT || RDKB_ONE_WIFI_PROD || defined(XER2_PORT)
#if defined(TCXB7_PORT) || defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(RDKB_ONE_WIFI_PROD) || defined(XER2_PORT)
    static const u8 he_phy_cap[HE_MAX_PHY_CAPAB_SIZE] = { 0x22, 0x20, 0x02, 0xc0, 0x0f, 0x03, 0x95,
        0x18, 0x00, 0xcc, 0x00 };
#endif // TCXB7_PORT || TCHCBRV2_PORT || SKYSR213_PORT || RDKB_ONE_WIFI_PROD || defined(XER2_PORT)
#if defined(XB10_PORT) || defined(TCXB8_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    static const u8 he_phy_cap[HE_MAX_PHY_CAPAB_SIZE] = { 0x22, 0x20, 0x42, 0xc0, 0x02, 0x03, 0x95,
        0x00, 0x00, 0xcc, 0x00 };
#endif //XB10_PORT || TCXB8_PORT || SCXER10_PORT || SCXF10_PORT
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
    static const u8 eht_phy_cap[EHT_PHY_CAPAB_LEN] = { 0x2c, 0x00, 0x03, 0xe0, 0x00, 0xe7, 0x00,
        0x7e, 0x00 };
#endif // SCXER10_PORT
#if HOSTAPD_VERSION >= 211
    static const u8 eht_mcs[] = { 0x44, 0x44, 0x44 };
#endif /* HOSTAPD_VERSION >= 211 */
    struct hostapd_iface *iface = &interface->u.ap.iface;

    radio->driver_data.capa.flags |= WPA_DRIVER_FLAGS_AP_UAPSD;

#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || \
    defined(SCXF10_PORT) || defined(XER2_PORT)
    free(radio->driver_data.extended_capa);
    radio->driver_data.extended_capa = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa, ext_cap, sizeof(ext_cap));
    free(radio->driver_data.extended_capa_mask);
    radio->driver_data.extended_capa_mask = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa_mask, ext_cap, sizeof(ext_cap));
    radio->driver_data.extended_capa_len = sizeof(ext_cap);
#endif // XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT || SCXF10_PORT || defined(XER2_PORT)

// To reset the bss transition bit under extended capabilities, since its based on 2GHz vap configuration from OneWiFi.
    if (radio->driver_data.extended_capa_len) {
        radio->driver_data.extended_capa_mask[2] &= 0xF7;
        radio->driver_data.extended_capa[2] &= 0xF7;
    }

    for (int i = 0; i < iface->num_hw_features; i++) {
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
        iface->hw_features[i].ht_capab = 0x19ef;
#else
        iface->hw_features[i].ht_capab = 0x11ef;
#endif // XB10_PORT || SCXER10_PORT
        iface->hw_features[i].a_mpdu_params &= ~(0x07 << 2);
        iface->hw_features[i].a_mpdu_params |= 0x05 << 2;
        memcpy(iface->hw_features[i].mcs_set, ht_mcs, sizeof(ht_mcs));
#if HOSTAPD_VERSION >= 211
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mcs, eht_mcs, sizeof(eht_mcs));
#endif /* HOSTAPD_VERSION >= 211 */

// XER-10 uses old kernel that does not support EHT cap NL parameters
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].eht_supported = true;
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mac_cap = 0x0082;
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].phy_cap, eht_phy_cap,
            sizeof(eht_phy_cap));
#endif // SCXER10_PORT

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(RDKB_ONE_WIFI_PROD) || \
    defined(XER2_PORT)
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mac_cap, he_mac_cap,
            sizeof(he_mac_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].phy_cap, he_phy_cap,
            sizeof(he_phy_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mcs, he_mcs, sizeof(he_mcs));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].ppet, he_ppet, sizeof(he_ppet));
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT || SCXF10_PORT || RDKB_ONE_WIFI_PROD || XER2_PORT

        for (int ch = 0; ch < iface->hw_features[i].num_channels; ch++) {
            iface->hw_features[i].channels[ch].max_tx_power = 30; // dBm
        }
    }
}

static void platform_get_radio_caps_5g(wifi_radio_info_t *radio, wifi_interface_info_t *interface)
{
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    static const u8 ext_cap[] = { 0x84, 0x00, 0x08, 0x02, 0x01, 0x00, 0x40, 0x40, 0x00, 0x40,
        0x20 };
#endif // XB10_PORT || SCXER10_PORT || SCXF10_PORT
#if defined(TCHCBRV2_PORT)
    static const u8 ext_cap[] = { 0x84, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x40, 0x00, 0x40,
        0x20 };
#endif // TCHCBRV2_PORT
#if defined(SKYSR213_PORT) || defined(XER2_PORT)
    static const u8 ext_cap[] = { 0x84, 0x00, 0x08, 0x82, 0x01, 0x00, 0x40, 0x40, 0x00, 0x40,
        0x20 };
#endif // SKYSR213_PORT || XER2_PORT
    static const u8 ht_mcs[16] = { 0xff, 0xff, 0xff, 0xff };
    static const u8 vht_mcs[8] = { 0xaa, 0xff, 0x00, 0x00, 0xaa, 0xff, 0x00, 0x20 };
#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
    static const u8 he_mac_cap[HE_MAX_MAC_CAPAB_SIZE] = { 0x05, 0x00, 0x18, 0x12, 0x00, 0x10 };
    static const u8 he_mcs[HE_MAX_MCS_CAPAB_SIZE] = { 0xaa, 0xff, 0xaa, 0xff, 0xaa, 0xff, 0xaa,
        0xff };
    static const u8 he_ppet[HE_MAX_PPET_CAPAB_SIZE] = { 0x7b, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71 };
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT || SCXF10_PORT || XER2_PORT
#if defined(TCXB7_PORT) || defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(XER2_PORT)
    static const u8 he_phy_cap[HE_MAX_PHY_CAPAB_SIZE] = { 0x4c, 0x20, 0x02, 0xc0, 0x6f, 0x1b, 0x95,
        0x18, 0x00, 0xcc, 0x00 };
#endif // TCXB7_PORT || TCHCBRV2_PORT || SKYSR213_PORT || XER2_PORT
#if defined(XB10_PORT) || defined(TCXB8_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    static const u8 he_phy_cap[HE_MAX_PHY_CAPAB_SIZE] = { 0x4c, 0x20, 0x42, 0xc0, 0x02, 0x1b, 0x95,
        0x00, 0x00, 0xcc, 0x00 };
#endif // TCXB8_PORT || SCXER10_PORT || SCXF10_PORT || XB10_PORT
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
    static const u8 eht_phy_cap[EHT_PHY_CAPAB_LEN] = { 0x2c, 0x00, 0x1b, 0xe0, 0x00, 0xe7, 0x00,
        0x7e, 0x00 };
#endif // SCXER10_PORT
#if HOSTAPD_VERSION >= 211
    static const u8 eht_mcs[] = { 0x44, 0x44, 0x44, 0x44, 0x44, 0x44 };
#endif /* HOSTAPD_VERSION >= 211 */
    struct hostapd_iface *iface = &interface->u.ap.iface;

    radio->driver_data.capa.flags |= WPA_DRIVER_FLAGS_AP_UAPSD | WPA_DRIVER_FLAGS_DFS_OFFLOAD;

#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || \
    defined(SCXF10_PORT) || defined(XER2_PORT)
    free(radio->driver_data.extended_capa);
    radio->driver_data.extended_capa = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa, ext_cap, sizeof(ext_cap));
    free(radio->driver_data.extended_capa_mask);
    radio->driver_data.extended_capa_mask = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa_mask, ext_cap, sizeof(ext_cap));
    radio->driver_data.extended_capa_len = sizeof(ext_cap);
#endif // XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT

// To reset the bss transition bit under extended capabilities, since its based on 5GHz vap configuration from OneWiFi.
    if (radio->driver_data.extended_capa_len) {
        radio->driver_data.extended_capa_mask[2] &= 0xF7;
        radio->driver_data.extended_capa[2] &= 0xF7;
    }
    for (int i = 0; i < iface->num_hw_features; i++) {
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
        iface->hw_features[i].ht_capab = 0x09ef;
#else
        iface->hw_features[i].ht_capab = 0x01ef;
#endif // XB10_PORT || SCXER10_PORT || SCXF10_PORT
        iface->hw_features[i].a_mpdu_params &= ~(0x07 << 2);
        iface->hw_features[i].a_mpdu_params |= 0x05 << 2;
        memcpy(iface->hw_features[i].mcs_set, ht_mcs, sizeof(ht_mcs));
#if defined(TCXB7_PORT) || defined(TCHCBRV2_PORT)
        iface->hw_features[i].vht_capab = 0x0f8b69b5;
#else
        iface->hw_features[i].vht_capab = 0x0f8b69b6;
#endif
        memcpy(iface->hw_features[i].vht_mcs_set, vht_mcs, sizeof(vht_mcs));

#if defined(TCXB7_PORT) || defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || \
    defined(TCHCBRV2_PORT) || defined(SKYSR213_PORT) || defined(SCXF10_PORT) || defined(XER2_PORT)
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mac_cap, he_mac_cap,
            sizeof(he_mac_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].phy_cap, he_phy_cap,
            sizeof(he_phy_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mcs, he_mcs, sizeof(he_mcs));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].ppet, he_ppet, sizeof(he_ppet));
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT || SCXF10_PORT || XER2_PORT

// XER-10 uses old kernel that does not support EHT cap NL parameters
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].eht_supported = true;
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mac_cap = 0x00c2;
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].phy_cap, eht_phy_cap,
            sizeof(eht_phy_cap));
#endif // SCXER10_PORT
#if HOSTAPD_VERSION >= 211
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mcs, eht_mcs, sizeof(eht_mcs));
#endif /* HOSTAPD_VERSION >= 211 */

        for (int ch = 0; ch < iface->hw_features[i].num_channels; ch++) {
            if (iface->hw_features[i].channels[ch].flag & HOSTAPD_CHAN_RADAR) {
                iface->hw_features[i].channels[ch].max_tx_power = 24; // dBm
            } else {
                iface->hw_features[i].channels[ch].max_tx_power = 30; // dBm
            }

            /* Re-enable DFS channels disabled due to missing WPA_DRIVER_FLAGS_DFS_OFFLOAD flag */
            if (iface->hw_features[i].channels[ch].flag & HOSTAPD_CHAN_DISABLED &&
                iface->hw_features[i].channels[ch].flag & HOSTAPD_CHAN_RADAR) {
                iface->hw_features[i].channels[ch].flag &= ~HOSTAPD_CHAN_DISABLED;
            }
        }
    }
}

static void platform_get_radio_caps_6g(wifi_radio_info_t *radio, wifi_interface_info_t *interface)
{
#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    static const u8 ext_cap[] = { 0x84, 0x00, 0x48, 0x02, 0x01, 0x00, 0x40, 0x40, 0x00, 0x40,
        0x21 };
#endif // XB10_PORT || SCXER10_PORT || SCXF10_PORT
#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    static const u8 he_mac_cap[HE_MAX_MAC_CAPAB_SIZE] = { 0x05, 0x00, 0x18, 0x12, 0x00, 0x10 };
    static const u8 he_phy_cap[HE_MAX_PHY_CAPAB_SIZE] = { 0x4c, 0x20, 0x42, 0xc0, 0x02, 0x1b, 0x95,
        0x00, 0x00, 0xcc, 0x00 };
    static const u8 he_mcs[HE_MAX_MCS_CAPAB_SIZE] = { 0xaa, 0xff, 0xaa, 0xff, 0xaa, 0xff, 0xaa,
        0xff };
    static const u8 he_ppet[HE_MAX_PPET_CAPAB_SIZE] = { 0x7b, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71 };
#endif // TCXB8_PORT || XB10_PORT || SCXER10_PORT || SCXF10_PORT
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
    static const u8 eht_phy_cap[EHT_PHY_CAPAB_LEN] = { 0x2e, 0x00, 0x00, 0x60, 0x00, 0xe7, 0x00,
        0x0e, 0x00 };
#endif // SCXER10_PORT
#if HOSTAPD_VERSION >= 211
    static const u8 eht_mcs[] = { 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44 };
#endif /* HOSTAPD_VERSION >= 211 */
    struct hostapd_iface *iface = &interface->u.ap.iface;
    radio->driver_data.capa.flags |= WPA_DRIVER_FLAGS_AP_UAPSD;

#if defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
    free(radio->driver_data.extended_capa);
    radio->driver_data.extended_capa = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa, ext_cap, sizeof(ext_cap));
    free(radio->driver_data.extended_capa_mask);
    radio->driver_data.extended_capa_mask = malloc(sizeof(ext_cap));
    memcpy(radio->driver_data.extended_capa_mask, ext_cap, sizeof(ext_cap));
    radio->driver_data.extended_capa_len = sizeof(ext_cap);
#endif // XB10_PORT || SCXER10_PORT || SCXF10_PORT

// To reset the bss transition bit under extended capabilities, since its based on 6GHz vap configuration from OneWiFi.
    if (radio->driver_data.extended_capa_len) {
        radio->driver_data.extended_capa_mask[2] &= 0xF7;
        radio->driver_data.extended_capa[2] &= 0xF7;
    }
    for (int i = 0; i < iface->num_hw_features; i++) {
#if defined(TCXB8_PORT) || defined(XB10_PORT) || defined(SCXER10_PORT) || defined(SCXF10_PORT)
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mac_cap, he_mac_cap,
            sizeof(he_mac_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].phy_cap, he_phy_cap,
            sizeof(he_phy_cap));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].mcs, he_mcs, sizeof(he_mcs));
        memcpy(iface->hw_features[i].he_capab[IEEE80211_MODE_AP].ppet, he_ppet, sizeof(he_ppet));
        iface->hw_features[i].he_capab[IEEE80211_MODE_AP].he_6ghz_capa = 0x06bd;
#endif // TCXB8_PORT || XB10_PORT || SCXER10_PORT || defined(SCXF10_PORT)

// XER-10 uses old kernel that does not support EHT cap NL parameters
#if defined(SCXER10_PORT) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].eht_supported = true;
        iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mac_cap = 0x00c2;
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].phy_cap, eht_phy_cap,
            sizeof(eht_phy_cap));
#endif // SCXER10_PORT
#if HOSTAPD_VERSION >= 211
        memcpy(iface->hw_features[i].eht_capab[IEEE80211_MODE_AP].mcs, eht_mcs, sizeof(eht_mcs));
#endif /* HOSTAPD_VERSION >= 211 */

        for (int ch = 0; ch < iface->hw_features[i].num_channels; ch++) {
            iface->hw_features[i].channels[ch].max_tx_power = 30; // dBm
        }
    }
}

int platform_get_radio_caps(wifi_radio_index_t index)
{
    wifi_radio_info_t *radio;
    wifi_interface_info_t *interface;

    radio = get_radio_by_rdk_index(index);
    if (radio == NULL) {
        wifi_hal_error_print("%s:%d failed to get radio for index: %d\n", __func__, __LINE__,
            index);
        return RETURN_ERR;
    }

#ifdef CONFIG_IEEE80211BE
        radio->driver_data.capa.flags2 |= WPA_DRIVER_FLAGS2_MLO;

        /*
         * FIXME: Hardcodes eml_capa and mld_capa_and_ops because brcm does not provide
         * this information and we have errors in hostap.
         *
         * Remove it when brcm makes the necessary changes.
         */
        radio->driver_data.iface_ext_capa[NL80211_IFTYPE_UNSPECIFIED].eml_capa =
            (((8 << 11) & EHT_ML_EML_CAPA_TRANSITION_TIMEOUT_MASK) |
                ((0 << 8) & EHT_ML_EML_CAPA_EMLMR_DELAY_MASK) |
                ((0 << 7) & EHT_ML_EML_CAPA_EMLMR_SUPP) |
                ((0 << 4) & EHT_ML_EML_CAPA_EMLSR_TRANS_DELAY_MASK) |
                (((0 << 1) & EHT_ML_EML_CAPA_EMLSR_PADDING_DELAY_MASK) |
                    ((1 << 0) & EHT_ML_EML_CAPA_EMLSR_SUPP)));

        radio->driver_data.iface_ext_capa[NL80211_IFTYPE_UNSPECIFIED].mld_capa_and_ops =
            ((0 << 12 & EHT_ML_MLD_CAPA_AAR_SUPP) |
                ((15 << 7) & EHT_ML_MLD_CAPA_FREQ_SEP_FOR_STR_MASK) |
                (EHT_ML_MLD_CAPA_TID_TO_LINK_MAP_ALL_TO_ALL |
                    EHT_ML_MLD_CAPA_TID_TO_LINK_MAP_ALL_TO_ONE) |
                ((0 << 4) & EHT_ML_MLD_CAPA_SRS_SUPP) |
                ((MAX_NUM_MLD_LINKS - 1) & EHT_ML_MLD_CAPA_MAX_NUM_SIM_LINKS_MASK));

#if (HOSTAPD_VERSION >= 211)
        wifi_multi_link_modes_t mld_oper_cap = 0;
        BOOL tid_negotiation = false;
        wifi_get_mld_eml_cap(radio->driver_data.iface_ext_capa[NL80211_IFTYPE_UNSPECIFIED].mld_capa_and_ops,
            radio->driver_data.iface_ext_capa[NL80211_IFTYPE_UNSPECIFIED].eml_capa,
            &mld_oper_cap, &tid_negotiation);
        radio->capab.TIDLinkMapNegotiation = tid_negotiation;
        radio->capab.mldOperationalCap = mld_oper_cap;
#endif

#endif /* CONFIG_IEEE80211BE */

    for (interface = hash_map_get_first(radio->interface_map); interface != NULL;
        interface = hash_map_get_next(radio->interface_map, interface)) {

        if (interface->vap_info.vap_mode == wifi_vap_mode_sta) {
            continue;
        }

        platform_get_radio_caps_common(radio, interface);

        if (strstr(interface->vap_info.vap_name, "2g")) {
            platform_get_radio_caps_2g(radio, interface);
        } else if (strstr(interface->vap_info.vap_name, "5g")) {
            platform_get_radio_caps_5g(radio, interface);
        } else if (strstr(interface->vap_info.vap_name, "6g")) {
            platform_get_radio_caps_6g(radio, interface);
        }
    }

    return RETURN_OK;
}

#else

int platform_get_radio_caps(wifi_radio_index_t index)
{
    return RETURN_OK;
}
#endif // TCXB7_PORT || TCXB8_PORT || XB10_PORT || SCXER10_PORT || TCHCBRV2_PORT || SKYSR213_PORT ||
       // SCXF10_PORT || RDKB_ONE_WIFI_PROD

int platform_get_reg_domain(wifi_radio_index_t radioIndex, UINT *reg_domain)
{
    return RETURN_OK;
}

int platform_set_beacon_prot(uint apIndex, bool isEnabled)
{
// Currently disabled - this should be enabled only on specific
// requirement and/or when there is a way to directly interact with the
// setting of beacon protection.
#ifdef BEACON_PROT
    wifi_interface_info_t *interface;

    interface = get_interface_by_vap_index(apIndex);
    if (interface == NULL) {
        wifi_hal_error_print("%s:%d: Failed to get interface for ap index: %d\n", __func__,
            __LINE__, apIndex);
        return RETURN_ERR;
    }
    wifi_hal_dbg_print("%s:%d: %s: set beacon protection %d\n", __func__, __LINE__, interface->name, isEnabled);

    v_secure_system("wl -i %s bcnprot enable %d", interface->name, isEnabled);
#else
    (void) apIndex;
    (void) isEnabled;
#endif
    return RETURN_OK;
}

#if defined(SCXER10_PORT) && defined(CONFIG_IEEE80211BE) && (LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0))
static bool platform_radio_state(wifi_radio_index_t index)
{
    FILE *fp;
    char radio_state[4] = {'\0'};

    fp = (FILE *)v_secure_popen("r", "wl -i wl%d isup", index);
    if (fp) {
        fgets(radio_state, sizeof(radio_state), fp);
        v_secure_pclose(fp);
    }
    return (radio_state[0] == '1') ? true : false;
}

static bool platform_is_eht_enabled(wifi_radio_index_t index)
{
    FILE *fp;
    char eht[16]={'\0'};

    fp = (FILE *)v_secure_popen("r", "wl -i wl%d eht", index);
    if (fp) {
        fgets(eht, sizeof(eht), fp);
        v_secure_pclose(fp);
    }
    return (eht[0] == '1') ? true : false;
}

bool platform_set_eht_hal_callback(wifi_interface_info_t *interface)
{
    wifi_hal_dbg_print("%s:%d EHT completed for %s\n", __func__, __LINE__, interface->name);

    l_eht_set = (--l_eht_interface_count <= 0) ? true : false;

    return l_eht_set;
}

static void platform_wait_for_eht(void)
{
    int i;

    usleep(200*1000);
    for (i = 0; i < 32; i++) {
        if (l_eht_set) {
            return;
        }
        usleep(25*1000);
    }
    return;
}

static void platform_create_bss_states_string(wifi_radio_index_t index, char *cmd, size_t size)
{
    int bss;
    int len = 0;

    memset(cmd, 0, size);
    len = snprintf(cmd, size, "wl -i wl%d bss", index);
    for (bss = 1; bss <= 7; bss++) {
        len += snprintf(&cmd[len], size-len, "; wl -i wl%d.%d bss", index, bss);
    }
}

static void platform_set_eht(wifi_radio_index_t index, bool enable)
{
    bool eht_enabled;
    bool radio_up;
    int bss;

    eht_enabled = platform_is_eht_enabled(index);
    if (eht_enabled == enable) {
        return;
    }

    l_eht_interface_count = 0;
    radio_up = platform_radio_state(index);
    if (radio_up) {
        FILE *fp;
        char bss_state[16]={'\0'};
        char cmd[256];

        l_eht_interface_count = 0;
        platform_create_bss_states_string(index, &cmd[0], sizeof(cmd));
        fp = (FILE *)v_secure_popen("r", cmd);
        if (fp) {
            while (fgets(bss_state, sizeof(bss_state), fp)) {
                if (!strncmp(bss_state, "up", 2)) {
                    l_eht_interface_count++;
                }
            }
            v_secure_pclose(fp);
        }
        wifi_hal_dbg_print("%s: total number of BSS up is %d\n", __func__, l_eht_interface_count);

        v_secure_system("wl -i wl%d down", index);
    }

    v_secure_system("wl -i wl%d eht %d", index, (enable) ? 1 : 0);
    v_secure_system("wl -i wl%d eht bssehtmode %d", index, (enable) ? 1 : 0);
    for (bss = 1; bss <= 7; bss++) {
        v_secure_system("wl -i wl%d.%d eht bssehtmode %d", index, bss, (enable) ? 1 : 0);
    }
    wifi_hal_dbg_print("%s: wl%d eht changed to %d\n", __func__, index, (enable == true) ? 1 : 0);
    if (radio_up) {
        l_eht_set = false;
        if (l_eht_interface_count) {
            g_eht_event_notify = platform_set_eht_hal_callback;
            v_secure_system("wl -i wl%d up", index);
            platform_wait_for_eht();
        } else {
            v_secure_system("wl -i wl%d up", index);
        }
    }

    g_eht_event_notify = NULL;

    return;
}

int platform_set_amsdu_tid(wifi_interface_info_t *interface, uint8_t *amsdu_tid)
{
    static uint8_t cur_amsdu_tid[MAX_NUM_RADIOS][RDK_VENDOR_NL80211_AMSDU_TID_MAX] = {
        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};

    int radio_index = interface->rdk_radio_index;

    for (int index = 0; index < RDK_VENDOR_NL80211_AMSDU_TID_MAX; index++) {
        /* minimize the calling of wl if same value */
        if (cur_amsdu_tid[radio_index][index] != amsdu_tid[index]) {
            v_secure_system("wl -i %s amsdu_tid %d %u", interface->name, index, amsdu_tid[index]);
            cur_amsdu_tid[radio_index][index] = amsdu_tid[index];
            wifi_hal_dbg_print("%s: %s amsdu_tid[%d] = %u\n", __func__, interface->name, index, amsdu_tid[index]);
        }
    }
    return RETURN_OK;
}
#endif

#ifdef CONFIG_IEEE80211BE

static struct hostapd_mld g_mlo_mld[MLD_UNIT_COUNT] = {0};

/*
 * Get MLD entry index.
 *
 * @note This is semantic trick to help distinguish between mld_unit and mld_id because according to
 * the spec MLD_ID has nothing to do with entry id and has its own calculation logic, but in fact in
 * hostapd-2.11 MLD_ID always evaluates to 0 regardless of the actual value of mld_id.
 */
static inline void set_mld_unit(struct hostapd_bss_config *conf, unsigned char mld_unit)
{
    conf->mld_id = mld_unit;
}
/*
 * Set MLD entry index.
 *
 * @note This is semantic trick to help distinguish between mld_unit and mld_id because according to
 * the spec MLD_ID has nothing to do with entry id and has its own calculation logic, but in fact in
 * hostapd-2.11 MLD_ID always evaluates to 0 regardless of the actual value of mld_id.
 */
static inline unsigned char get_mld_unit(struct hostapd_bss_config *conf)
{
    return conf->mld_id;
}

#if defined(MLO_ENAB)
static bool mlo_has_single_link_group(void)
{
    unsigned char mld_unit;

    for (mld_unit = 0; mld_unit < MLD_UNIT_COUNT; mld_unit++) {
        if (g_mlo_mld[mld_unit].num_links == 1) {
            return true;
        }
    }

    return false;
}
#endif /* MLO_ENAB */

int nl80211_drv_mlo_msg(struct nl_msg *msg, struct nl_msg **msg_mlo, void *priv,
    struct wpa_driver_ap_params *params)
{
    (void)msg;

    *msg_mlo = NULL;

/*
 *  Currently only 'XB10_PORT' support the nl mlo vendor commands.
 */
#if defined(MLO_ENAB)
    wifi_interface_info_t *interface;
    struct hostapd_bss_config *conf;
    struct hostapd_data *hapd;
    struct nlattr *nlattr_vendor;
    mac_addr_str_t mld_addr = {0};
    unsigned char apply;
    unsigned char mld_enable, set_mld_mac = FALSE;

    interface = (wifi_interface_info_t *)priv;
    conf = &interface->u.ap.conf;
    hapd = &interface->u.ap.hapd;

    /*
     * NOTE: According to the new updates of the brcm contract of sending the message
     * `RDK_VENDOR_NL80211_SUBCMD_SET_MLD` we can't send this message for config -1 (`link_id=-1`).
     */
    if (!params->mld_ap && (u8)hapd->mld_link_id == UNDEFINED_MLD_LINK_ID) {
        wifi_hal_dbg_print("%s:%d skip Non-MLO iface:%s:\n", __func__, __LINE__, conf->iface);
        return 0;
    }

    // Validation
    if (params->mld_ap) {
        if (get_mld_unit(conf) != (unsigned char)-1 && get_mld_unit(conf) >= RDK_VENDOR_MAX_NUM_MLD_UNIT) {
            wifi_hal_error_print("%s:%d: Invalid mld_id:%u\n", __func__, __LINE__, conf->mld_id);
            return -1;
        }
        if ((u8)params->mld_link_id != UNDEFINED_MLD_LINK_ID &&
            params->mld_link_id >= RDK_VENDOR_MAX_NUM_MLD_LINKS) {
            wifi_hal_error_print("%s:%d: Invalid mld_link_id:%u\n", __func__, __LINE__,
                params->mld_link_id);
            return -1;
        }

        (void)to_mac_str(hapd->mld->mld_addr, mld_addr);
    }

    mld_enable = (params->mld_ap && get_mld_unit(conf) < MLD_UNIT_COUNT) ? 1 : 0;

    /*
     * The mld mac address, if given, must be either
     * 1. The link address of the MAP's.
     * 2. A complete different address from other AAPs' link addresses.
     */
    if (params->mld_ap && params->mld_link_id == 0 && !is_zero_ether_addr(hapd->mld->mld_addr))
        set_mld_mac = TRUE;

    /*
    * A Broadcom AP-MLD requires at least two links. A group with exactly one link is an incomplete
    * MLD that the driver would reject (-2) on apply. If any group is in that transient one-link state
    * defer the apply until the group is complete (>= 2 links) or fully dissolved (0 links).
    */
    apply = mlo_has_single_link_group() ? FALSE : TRUE;
    if (!apply) {
        wifi_hal_info_print("%s:%d iface:%s link_id:%u - deferring apply: an MLD group has only "
            "one link, waiting for it to complete (>=2 links) or dissolve\n",
            __func__, __LINE__, conf->iface, params->mld_link_id);
    }

    wifi_hal_dbg_print(
        "%s:%d iface:%s - mld_ap:%d mld_enab:%d mld_unit:%u mld_link_id:%u mld_addr:%s apply:%d set_mld_mac:%d\n",
        __func__, __LINE__, conf->iface, params->mld_ap, mld_enable, get_mld_unit(conf), params->mld_link_id,
        mld_addr, apply, set_mld_mac);

    /*
     * message format
     *
     * NL80211_ATTR_VENDOR_DATA
     * RDK_VENDOR_ATTR_MLD_ENABLE
     * RDK_VENDOR_ATTR_MLD_UNIT
     * RDK_VENDOR_ATTR_MLD_LINK_ID
     * RDK_VENDOR_ATTR_MLD_MAC
     * RDK_VENDOR_ATTR_MLD_CONFIG_APPLY
     */
    if ((*msg_mlo = nl80211_drv_vendor_cmd_msg(g_wifi_hal.nl80211_id, interface, 0, OUI_COMCAST,
             RDK_VENDOR_NL80211_SUBCMD_SET_MLD)) == NULL ||
        (nlattr_vendor = nla_nest_start(*msg_mlo, NL80211_ATTR_VENDOR_DATA)) == NULL ||
        nla_put_u8(*msg_mlo, RDK_VENDOR_ATTR_MLD_ENABLE, mld_enable) < 0 ||
        (params->mld_ap ?
                (nla_put_u8(*msg_mlo, RDK_VENDOR_ATTR_MLD_UNIT, get_mld_unit(conf)) < 0 ||
                    nla_put_u8(*msg_mlo, RDK_VENDOR_ATTR_MLD_LINK_ID, params->mld_link_id) < 0 ||
                    (set_mld_mac &&
                        nla_put(*msg_mlo, RDK_VENDOR_ATTR_MLD_MAC, ETH_ALEN, hapd->mld->mld_addr) <
                            0)) :
                0) ||
        nla_put_u8(*msg_mlo, RDK_VENDOR_ATTR_MLD_CONFIG_APPLY, apply) < 0) {
        wifi_hal_error_print("%s:%d Failed to create NL command\n", __func__, __LINE__);
        nlmsg_free(*msg_mlo);
        return -1;
    }
    nla_nest_end(*msg_mlo, nlattr_vendor);
#endif /* MLO_ENAB */

    return 0;
}

int nl80211_send_mlo_msg(struct nl_msg *msg)
{
    return ((msg != NULL) ? nl80211_send_and_recv(msg, NULL, &g_wifi_hal, NULL, NULL) : 0);
}

void wifi_drv_get_phy_eht_cap_mac(struct eht_capabilities *eht_capab, struct nlattr **tb) {
    if (tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC] &&
        nla_len(tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC]) >= 2) {
        const u8 *pos;

        pos = nla_data(tb[NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC]);
        eht_capab->mac_cap = WPA_GET_LE16(pos);
    }
}

#if 0
/* TODO: temporary solution, mld id should come from vap configuration */
static unsigned char platform_get_mld_unit_for_ap(int ap_index)
{
    unsigned char res;

    if(is_wifi_hal_vap_private(ap_index)) {
        res = 0;
    } else if(is_wifi_hal_vap_xhs(ap_index)) {
        res = 1;
    } else if(is_wifi_hal_vap_hotspot_open(ap_index)) {
        res = 2;
    } else if(is_wifi_hal_vap_lnf_psk(ap_index)) {
        res = 3;
    } else if(is_wifi_hal_vap_hotspot_secure(ap_index)) {
        res = 4;
    } else if(is_wifi_hal_vap_lnf_radius(ap_index)) {
        res = 5;
    } else if(is_wifi_hal_vap_mesh_backhaul(ap_index)) {
        res = 6;
    } else {
        res = 7;
    }

    wifi_hal_dbg_print("%s:%d mld_unit:%u for the ap_index:%d\n", __func__, __LINE__, res, ap_index);
    return res;
}
#endif

static unsigned char platform_get_link_id_for_radio_index(unsigned int radio_index, unsigned int ap_index)
{
    int mlo_config[4];
    unsigned char res = NL80211_DRV_LINK_ID_NA;

    if (radio_index < (sizeof(mlo_config) / sizeof(*mlo_config))) {
        char *wl_mlo_config;

#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
        wl_mlo_config = nvram_kget("wl_mlo_config");
#else
        wl_mlo_config = nvram_get("wl_mlo_config");
#endif
        if (wl_mlo_config != NULL) {
            int ret;

            ret = sscanf(wl_mlo_config, "%d %d %d %d", &mlo_config[0], &mlo_config[1],
                &mlo_config[2], &mlo_config[3]);

            if ((sizeof(mlo_config) / sizeof(*mlo_config)) == ret &&
                mlo_config[radio_index] < (sizeof(mlo_config) / sizeof(*mlo_config)) &&
                mlo_config[radio_index] >= -1) {
                res = (unsigned char)mlo_config[radio_index];
            }
        }
    }

    wifi_hal_dbg_print("%s:%d link_id:%u for the radio_index:%u ap_index:%u\n", __func__, __LINE__,
        res, radio_index, ap_index);
    return res;
}

#if 0
static unsigned char platform_iface_is_mlo_ap(const char *iface)
{
    char name[32 + sizeof("_bss_mlo_mode")];
    const char *wl_bss_mlo_mode;
    unsigned char res;

    (void)snprintf(name, sizeof(name), "%s_bss_mlo_mode", iface);
    wl_bss_mlo_mode = nvram_get(name);
    res = ((wl_bss_mlo_mode != NULL) ? atoi(wl_bss_mlo_mode) : 0);

    wifi_hal_dbg_print("%s:%d mld_ap:%u for the iface:%s\n", __func__, __LINE__, res, iface);
    return res;
}
#endif

static void nvram_update_wl_mlo_apply(const char *iface, unsigned char mlo_apply, int *nvram_changed)
{
    char name[32 + sizeof("_mlo_apply")];
    const char *last_mld_vap = "wl2.4";
    const char *wl_mlo_apply;
    unsigned char res;

    (void)snprintf(name, sizeof(name), "%s_mlo_apply", last_mld_vap);
    wl_mlo_apply = nvram_get(name);
    res = ((wl_mlo_apply != NULL) ? atoi(wl_mlo_apply) : 0);
    if (res == mlo_apply) {
        return; /* No changes are needed */
    }

    set_decimal_nvram_param(name, mlo_apply);
    *nvram_changed |= USER_NVRAM_CHANGED;
    wifi_hal_info_print("%s:%d Updating wl_mlo_apply nvram %s=%u for the iface:%s\n", __func__,
        __LINE__, name, mlo_apply, iface);
}

static void nvram_update_wl_bss_mlo_mode(const char *iface, unsigned char bss_mlo_mode, int *nvram_changed)
{
    char name[32 + sizeof("_bss_mlo_mode")];
    const char *wl_bss_mlo_mode;
    unsigned char res;

    (void)snprintf(name, sizeof(name), "%s_bss_mlo_mode", iface);
    wl_bss_mlo_mode = nvram_get(name);
    res = ((wl_bss_mlo_mode != NULL) ? atoi(wl_bss_mlo_mode) : 0);
    if (res == bss_mlo_mode) {
        return; /* No changes are needed */
    }

    set_decimal_nvram_param(name, bss_mlo_mode);
    *nvram_changed |= USER_NVRAM_CHANGED;
    wifi_hal_info_print("%s:%d Updating wl_bss_mlo_mode nvram %s=%u for the iface:%s\n", __func__,
        __LINE__, name, bss_mlo_mode, iface);
}

static void nvram_update_wl_mlo_config(unsigned int radio_index, int mld_link_id, int *nvram_changed)
{
    int mlo_config[4] = { -1, -1, -1, -1 };
    char *wl_mlo_config = NULL;
    char new_nvram_val[BUF_SIZE];

    if (radio_index >= (sizeof(mlo_config) / sizeof(*mlo_config))) {
        wifi_hal_error_print("%s:%d: radio_index:%d out of range (max radio_index: %lu)!\n",
            __func__, __LINE__, radio_index, (sizeof(mlo_config) / sizeof(*mlo_config)) - 1);
        return;
    }
    if ((u8)mld_link_id == (u8)NL80211_DRV_LINK_ID_NA) {
        mld_link_id = -1;
    }

    /* Format of nvram wl_mlo_config="-1 -1 -1 -1" */
#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
    wl_mlo_config = nvram_kget("wl_mlo_config");
#else
    wl_mlo_config = nvram_get("wl_mlo_config");
#endif
    if (wl_mlo_config != NULL) {
        int ret;

        ret = sscanf(wl_mlo_config, "%d %d %d %d", &mlo_config[0], &mlo_config[1], &mlo_config[2],
            &mlo_config[3]);

        if ((sizeof(mlo_config) / sizeof(*mlo_config)) == ret &&
            mlo_config[radio_index] < (int)(sizeof(mlo_config) / sizeof(*mlo_config)) &&
            mlo_config[radio_index] >= -1) {
            if (mlo_config[radio_index] == mld_link_id) {
                return; /* No changes are needed */
            }
        }
    }

    mlo_config[radio_index] = mld_link_id;
    memset(new_nvram_val, 0, sizeof(new_nvram_val));
    snprintf(new_nvram_val, sizeof(new_nvram_val), "%d %d %d %d", mlo_config[0], mlo_config[1],
        mlo_config[2], mlo_config[3]);
#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
    nvram_kset("wl_mlo_config", new_nvram_val);
    *nvram_changed |= KERNEL_NVRAM_CHANGED;
#else
    set_string_nvram_param("wl_mlo_config", new_nvram_val);
    *nvram_changed |= USER_NVRAM_CHANGED;
#endif
    wifi_hal_info_print("%s:%d Updating nvram wl_mlo_config with new value: %s\n", __func__,
        __LINE__, new_nvram_val);
}

static struct hostapd_mld *get_mlo_mld(unsigned char mld_unit, char *mac)
{
    if (mld_unit >= MLD_UNIT_COUNT) {
        wifi_hal_error_print("%s:%d: mld_unit:%d out of range (MLD_UNIT_COUNT: %d)!\n", __func__,
            __LINE__, mld_unit, MLD_UNIT_COUNT);
        return NULL;
    }

    if (g_mlo_mld[mld_unit].name[0] == '\0') {
        /* Not initialized yet - Initializing it during the first usage */
        dl_list_init(&g_mlo_mld[mld_unit].links);
        snprintf(g_mlo_mld[mld_unit].name, sizeof(g_mlo_mld[mld_unit].name), "mld_unit_%u",
            mld_unit);
    }
    memcpy(g_mlo_mld[mld_unit].mld_addr, mac, ETH_ALEN);
    return &g_mlo_mld[mld_unit];
}

static void mlo_remove_link(struct hostapd_data *hapd)
{
    struct hostapd_mld *mld = hapd->mld;

    wifi_hal_info_print("%s:%d - iface:%s removing VAP from MLD group - num_links:%d "
        "is_first_bss:%d link_id:%d\n", __func__, __LINE__, hapd->conf->iface,
        mld ? mld->num_links : 0, hostapd_mld_is_first_bss(hapd), hapd->mld_link_id);

    /* deinit_bss removes link from MLD group and cleans up data gracefully */
    deinit_bss(hapd);
}

int update_hostap_mlo(wifi_interface_info_t *interface)
{
    struct hostapd_bss_config *conf;
    struct hostapd_data *hapd;
    wifi_vap_info_t *vap;
    wifi_radio_info_t *radio = NULL;
    bool radio_enabled = false;
    struct hostapd_mld *new_mld = NULL;
    wifi_mld_common_info_t *mld_conf;
    u8 mld_ap;
    int nvram_changed = 0;
    bool is_vap_private = false;

    conf = &interface->u.ap.conf;
    hapd = &interface->u.ap.hapd;
    vap = &interface->vap_info;

    if (vap->vap_mode != wifi_vap_mode_ap) {
        wifi_hal_error_print("%s:%d: iface:%s is not AP\n", __func__, __LINE__, conf->iface);
        return RETURN_OK;
    }
    set_mld_unit(conf, -1);
    conf->okc = 0;

    is_vap_private = is_wifi_hal_vap_private(vap->vap_index);

    if (!is_vap_private && !is_wifi_hal_vap_mesh_backhaul(vap->vap_index)) {
        hapd->mld_link_id = -1;
        wifi_hal_info_print("%s:%d: iface:%s MLO is not allowed for this AP\n", __func__, __LINE__, conf->iface);
        return RETURN_OK;
    }
    radio = get_radio_by_rdk_index(vap->radio_index);
    radio_enabled = (radio != NULL) ? radio->oper_param.enable : false;
    mld_conf = &vap->u.bss_info.mld_info.common_info;
    nvram_update_wl_mlo_apply(conf->iface, 1, &nvram_changed);

    if (is_vap_private) {
         if (!radio->oper_param.EcoPowerDown) {
             nvram_update_wl_mlo_config(vap->radio_index,
                     mld_conf->mld_link_id < MAX_NUM_MLD_LINKS ? mld_conf->mld_link_id : -1, &nvram_changed);
         } else {
             wifi_hal_info_print("%s:%d Not updating the mlo_config for radio_index : %d due to ecomode\n",
                __func__, __LINE__, vap->radio_index);
         }
    }

    hapd->mld_link_id = platform_get_link_id_for_radio_index(vap->radio_index, vap->vap_index);
    mld_ap = vap->u.bss_info.enabled && radio_enabled && (!conf->disable_11be && mld_conf->mld_enable &&
        (hapd->mld_link_id < MAX_NUM_MLD_LINKS));
    nvram_update_wl_bss_mlo_mode(conf->iface, mld_ap, &nvram_changed);
    if (nvram_changed & USER_NVRAM_CHANGED) {
        wifi_hal_info_print("%s:%d nvram was changed => nvram_commit()\n", __func__, __LINE__);
        nvram_commit();
    }
#if defined(SCXF10_PORT) || defined(SCXER10_PORT)
    if (nvram_changed & KERNEL_NVRAM_CHANGED) {
        wifi_hal_info_print("%s:%d kernel nvram was changed => nvram_kcommit()\n", __func__, __LINE__);
        nvram_kcommit();
    }
#endif

    if (mld_ap) {
        conf->mld_ap = mld_ap;
        set_mld_unit(conf, mld_conf->mld_id);
        new_mld = get_mlo_mld(get_mld_unit(conf), mld_conf->mld_addr);
        /*
            * NOTE: For MLO, we need to enable okc=1, or disable_pmksa_caching=1, otherwise there
            * will be problems with PMKID for link AP
            */
        conf->okc = 1;

        if (hapd->mld != new_mld) {
            wifi_hal_info_print("%s:%d: iface:%s mld group transition to mld_id:%u link_id:%u vap_name:%s\n",
                __func__, __LINE__, conf->iface, mld_conf->mld_id, hapd->mld_link_id, vap->vap_name);
            if (hapd->mld)
                mlo_remove_link(hapd);
            hapd->mld = new_mld;
        }
    } else {
        if (hapd->mld) {
            mlo_remove_link(hapd);
            hapd->mld = NULL;
#if defined(MLO_ENAB)
            if (!vap->u.bss_info.enabled || !radio_enabled) {
                /* In case VAP was part of MLO we need to update driver about disabled MLO VAP here,
                 * because nl80211_drv_mlo_msg(called from start_bss) is not called when VAP is disabled
                 */
                nl80211_send_mld_vap_disable(interface);
            }
#endif /* MLO_ENAB */
        }
        conf->mld_ap = mld_ap;
    }

    wifi_hal_info_print("%s:%d: iface:%s vap_enabled %d radio_enabled: %d mld_enable: %d mld_ap:%d mld_unit:%u mld_link_id:%u\n",
        __func__, __LINE__, conf->iface, vap->u.bss_info.enabled, radio_enabled, mld_conf->mld_enable,
        conf->mld_ap, get_mld_unit(conf), hapd->mld_link_id);

    return RETURN_OK;
}
#endif /* CONFIG_IEEE80211BE */
