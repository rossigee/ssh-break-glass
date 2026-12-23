/*
 * Signing protocol framing (README.md, "Signing protocol").
 * All integers are little-endian.
 *
 *   offset 0      magic 0xA5
 *   offset 1      message type
 *   offset 2..3   payload length (<= BG_FRAME_MAX_PAYLOAD)
 *   offset 4..    payload
 *   after payload CRC-16/CCITT-FALSE over every preceding byte of the frame
 */
#ifndef BG_FRAME_H
#define BG_FRAME_H

#include <stddef.h>
#include <stdint.h>

#define BG_FRAME_MAGIC 0xA5
#define BG_FRAME_HEADER_LEN 4
#define BG_FRAME_CRC_LEN 2
#define BG_FRAME_MAX_PAYLOAD 1100

#define BG_SIGN_MAX_LABEL 64
#define BG_SIGN_MAX_DATA 1024
#define BG_SIGNATURE_LEN 64

enum {
    BG_MSG_HELLO = 0x01,
    BG_MSG_HELLO_RESPONSE = 0x81,
    BG_MSG_SIGN_REQUEST = 0x02,
    BG_MSG_SIGN_RESPONSE = 0x82,
};

enum {
    BG_STATUS_APPROVED = 0x00,
    BG_STATUS_DENIED = 0x01,
    BG_STATUS_TIMEOUT = 0x02,
    BG_STATUS_BAD_REQUEST = 0x03,
    BG_STATUS_BUSY = 0x04,
};

#define BG_PROTOCOL_VERSION 1

typedef struct {
    uint8_t type;
    uint16_t payload_len;
    const uint8_t* payload;
} bg_frame_t;

typedef struct {
    uint32_t request_id;
    const uint8_t* label;
    uint8_t label_len;
    const uint8_t* data;
    uint16_t data_len;
} bg_sign_request_t;

/* CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no xorout. */
uint16_t bg_crc16(const uint8_t* buf, size_t len);

/*
 * Given the first bytes received, returns the total frame length once the
 * 4-byte header is available, or 0 if more header bytes are needed. Returns
 * -1 if the magic byte or length is invalid.
 */
int bg_frame_total_length(const uint8_t* buf, size_t have);

/* Encodes a frame. Returns the frame length, or 0 if out is too small or the payload is too large. */
size_t bg_frame_encode(uint8_t type, const uint8_t* payload, uint16_t payload_len,
                       uint8_t* out, size_t cap);

/* Validates magic, length and CRC of one complete frame. Returns 0 on success, -1 otherwise. */
int bg_frame_decode(const uint8_t* buf, size_t len, bg_frame_t* frame);

/* Parses a SIGN_REQUEST payload. Returns 0 on success, -1 if any field is out of range. */
int bg_sign_request_parse(const uint8_t* payload, uint16_t payload_len, bg_sign_request_t* req);

/*
 * Encodes a SIGN_RESPONSE frame. signature may be NULL unless status is
 * BG_STATUS_APPROVED. Returns the frame length, or 0 on failure.
 */
size_t bg_sign_response_encode(uint32_t request_id, uint8_t status,
                               const uint8_t signature[BG_SIGNATURE_LEN],
                               uint8_t* out, size_t cap);

#endif /* BG_FRAME_H */
