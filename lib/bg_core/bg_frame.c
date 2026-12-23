#include "bg_frame.h"

#include <string.h>

uint16_t bg_crc16(const uint8_t* buf, size_t len) {
    uint16_t crc = 0xFFFF;
    size_t i;
    for(i = 0; i < len; i++) {
        int bit;
        crc ^= (uint16_t)buf[i] << 8;
        for(bit = 0; bit < 8; bit++) {
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static uint16_t get_u16(const uint8_t* p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t get_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void put_u16(uint8_t* p, uint16_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
}

static void put_u32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff;
    p[3] = (v >> 24) & 0xff;
}

int bg_frame_total_length(const uint8_t* buf, size_t have) {
    uint16_t plen;
    if(have < BG_FRAME_HEADER_LEN) return 0;
    if(buf[0] != BG_FRAME_MAGIC) return -1;
    plen = get_u16(buf + 2);
    if(plen > BG_FRAME_MAX_PAYLOAD) return -1;
    return BG_FRAME_HEADER_LEN + plen + BG_FRAME_CRC_LEN;
}

size_t bg_frame_encode(uint8_t type, const uint8_t* payload, uint16_t payload_len,
                       uint8_t* out, size_t cap) {
    size_t total = BG_FRAME_HEADER_LEN + payload_len + BG_FRAME_CRC_LEN;
    if(payload_len > BG_FRAME_MAX_PAYLOAD || total > cap) return 0;
    if(payload_len > 0 && payload == NULL) return 0;

    out[0] = BG_FRAME_MAGIC;
    out[1] = type;
    put_u16(out + 2, payload_len);
    if(payload_len > 0) memcpy(out + BG_FRAME_HEADER_LEN, payload, payload_len);
    put_u16(out + BG_FRAME_HEADER_LEN + payload_len,
            bg_crc16(out, BG_FRAME_HEADER_LEN + payload_len));
    return total;
}

int bg_frame_decode(const uint8_t* buf, size_t len, bg_frame_t* frame) {
    int expected = bg_frame_total_length(buf, len);
    uint16_t crc_wire;
    uint16_t crc_calc;

    if(expected <= 0 || (size_t)expected != len) return -1;

    frame->type = buf[1];
    frame->payload_len = get_u16(buf + 2);
    frame->payload = buf + BG_FRAME_HEADER_LEN;

    crc_wire = get_u16(buf + len - BG_FRAME_CRC_LEN);
    crc_calc = bg_crc16(buf, len - BG_FRAME_CRC_LEN);
    return (crc_wire == crc_calc) ? 0 : -1;
}

int bg_sign_request_parse(const uint8_t* payload, uint16_t payload_len, bg_sign_request_t* req) {
    size_t off = 0;
    uint8_t label_len;
    uint16_t data_len;

    if(payload_len < 4 + 1) return -1;
    req->request_id = get_u32(payload);
    off += 4;

    label_len = payload[off++];
    if(label_len > BG_SIGN_MAX_LABEL) return -1;
    if(payload_len < off + label_len + 2) return -1;
    req->label = payload + off;
    req->label_len = label_len;
    off += label_len;

    data_len = get_u16(payload + off);
    off += 2;
    if(data_len > BG_SIGN_MAX_DATA) return -1;
    if(payload_len != off + data_len) return -1;
    req->data = payload + off;
    req->data_len = data_len;
    return 0;
}

size_t bg_sign_response_encode(uint32_t request_id, uint8_t status,
                               const uint8_t signature[BG_SIGNATURE_LEN],
                               uint8_t* out, size_t cap) {
    uint8_t payload[4 + 1 + BG_SIGNATURE_LEN];
    uint16_t plen = 5;

    put_u32(payload, request_id);
    payload[4] = status;
    if(status == BG_STATUS_APPROVED) {
        if(signature == NULL) return 0;
        memcpy(payload + 5, signature, BG_SIGNATURE_LEN);
        plen = 5 + BG_SIGNATURE_LEN;
    }
    return bg_frame_encode(BG_MSG_SIGN_RESPONSE, payload, plen, out, cap);
}
