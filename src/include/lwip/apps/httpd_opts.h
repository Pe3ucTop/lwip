/**
 * @file
 * HTTP server options list
 */

/*
 * Copyright (c) 2001-2003 Swedish Institute of Computer Science.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
 * OF SUCH DAMAGE.
 *
 * This file is part of the lwIP TCP/IP stack.
 *
 * Author: Adam Dunkels <adam@sics.se>
 *
 * This version of the file has been modified by Texas Instruments to offer
 * simple server-side-include (SSI) and Common Gateway Interface (CGI)
 * capability.
 */

#ifndef LWIP_HDR_APPS_HTTPD_OPTS_H
#define LWIP_HDR_APPS_HTTPD_OPTS_H

#include "lwip/opt.h"
#include "lwip/prot/iana.h"

/**
 * @defgroup httpd_opts Options
 * @ingroup httpd
 * @{
 */

/** Set this to 1 to support CGI (old style).
 *
 * This old style CGI support works by registering an array of URLs and
 * associated CGI handler functions (@ref http_set_cgi_handlers).
 * This list is scanned just before fs_open is called from request handling.
 * The handler can return a new URL that is used internally by the httpd to
 * load the returned page (passed to fs_open).
 *
 * Use this CGI type e.g. to execute specific actions and return a page that
 * does not depend on the CGI parameters.
 */
#if !defined LWIP_HTTPD_CGI || defined __DOXYGEN__
#define LWIP_HTTPD_CGI            0
#endif

/** Set this to 1 to support CGI (new style).
 *
 * This new style CGI support works by calling a global function
 * (@ref tCGIHandler) for all URLs that are found. fs_open is called first
 * and the URL can not be written by the CGI handler. Instead, this handler gets
 * passed the http file state, an object where it can store information derived
 * from the CGI URL or parameters. This file state is later passed to SSI, so
 * the SSI code can return data depending on CGI input.
 *
 * Use this CGI handler if you want CGI information passed on to SSI.
 */
#if !defined LWIP_HTTPD_CGI_SSI || defined __DOXYGEN__
#define LWIP_HTTPD_CGI_SSI        0
#endif

/** Set this to 1 to support SSI (Server-Side-Includes)
 *
 * In contrast to other http servers, this only calls a preregistered callback
 * function (@see http_set_ssi_handler) for each tag (in the format of
 * <!--#tag-->) encountered in SSI-enabled pages.
 * SSI-enabled pages must have one of the predefined SSI-enabled file extensions.
 * All files with one of these extensions are parsed when sent.
 *
 * A downside of the current SSI implementation is that persistent connections
 * don't work, as the file length is not known in advance (and httpd currently
 * relies on the Content-Length header for persistent connections).
 *
 * To save memory, the maximum tag length is limited (@see LWIP_HTTPD_MAX_TAG_NAME_LEN).
 * To save memory, the maximum insertion string length is limited (@see
 * LWIP_HTTPD_MAX_TAG_INSERT_LEN). If this is not enough, @ref LWIP_HTTPD_SSI_MULTIPART
 * can be used.
 */
#if !defined LWIP_HTTPD_SSI || defined __DOXYGEN__
#define LWIP_HTTPD_SSI            0
#endif

/** Set this to 1 to implement an SSI tag handler callback that gets a const char*
 * to the tag (instead of an index into a pre-registered array of known tags)
 * If this is 0, the SSI handler callback function is only called pre-registered tags.
 */
#if !defined LWIP_HTTPD_SSI_RAW || defined __DOXYGEN__
#define LWIP_HTTPD_SSI_RAW        0
#endif

/** Set this to 0 to prevent parsing the file extension at runtime to decide
 * if a file should be scanned for SSI tags or not.
 * Default is 1 (file extensions are checked using the g_pcSSIExtensions array)
 * Set to 2 to override this runtime test function. In this case, you have to
 * provide an external function that does the check:
 *   u8_t http_uri_is_ssi(struct fs_file *file, const char *uri)
 *
 * This is enabled by default, but if you only use a newer version of makefsdata
 * supporting the "-ssi" option, this info is already present in
 */
#if !defined LWIP_HTTPD_SSI_BY_FILE_EXTENSION || defined __DOXYGEN__
#define LWIP_HTTPD_SSI_BY_FILE_EXTENSION  1
#endif

/** This is a list of file extensions handled as SSI files. This define
 * is used to initialize a 'const char *const[]'. It is only used if
 * LWIP_HTTPD_SSI_BY_FILE_EXTENSION != 0.
 */
#if !defined LWIP_HTTPD_SSI_EXTENSIONS || defined __DOXYGEN__
#define LWIP_HTTPD_SSI_EXTENSIONS ".shtml", ".shtm", ".ssi", ".xml", ".json"
#endif

/** Set this to 1 to support HTTP POST */
#if !defined LWIP_HTTPD_SUPPORT_POST || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_POST   0
#endif

/** Set this to 1 (requires LWIP_HTTPD_SUPPORT_POST) to compile
 * httpd_post_dispatch.c: it implements httpd_post_begin(),
 * httpd_post_receive_data() and httpd_post_finished() and forwards each
 * request to one of several handlers registered with
 * httpd_post_sink_register(). The application must not define these
 * functions itself then.
 */
#if !defined LWIP_HTTPD_POST_DISPATCH || defined __DOXYGEN__
#define LWIP_HTTPD_POST_DISPATCH          0
#endif

/** Maximum number of POST sinks for LWIP_HTTPD_POST_DISPATCH */
#if !defined HTTPD_POST_DISPATCH_MAX_SINKS || defined __DOXYGEN__
#define HTTPD_POST_DISPATCH_MAX_SINKS     4
#endif

/** Maximum number of POST requests in progress at the same time for
 * LWIP_HTTPD_POST_DISPATCH. Further requests get HTTPD_POST_DISPATCH_URI_BUSY.
 */
#if !defined HTTPD_POST_DISPATCH_MAX_CONNS || defined __DOXYGEN__
#define HTTPD_POST_DISPATCH_MAX_CONNS     4
#endif

/** Response URI if no POST sink matches the request */
#if !defined HTTPD_POST_DISPATCH_URI_NO_SINK || defined __DOXYGEN__
#define HTTPD_POST_DISPATCH_URI_NO_SINK   "/404.html"
#endif

/** Response URI if HTTPD_POST_DISPATCH_MAX_CONNS requests are in progress */
#if !defined HTTPD_POST_DISPATCH_URI_BUSY || defined __DOXYGEN__
#define HTTPD_POST_DISPATCH_URI_BUSY      "/503.html"
#endif

/** Response URI if httpd_post_finished() is called for an unknown connection */
#if !defined HTTPD_POST_DISPATCH_URI_ERROR || defined __DOXYGEN__
#define HTTPD_POST_DISPATCH_URI_ERROR     "/500.html"
#endif

/** Set this to 1 to compile http_multipart.c, a streaming parser for
 * multipart/form-data request bodies (RFC 7578). It does not depend on
 * httpd and can be used from any POST handler.
 */
#if !defined LWIP_HTTPD_MULTIPART || defined __DOXYGEN__
#define LWIP_HTTPD_MULTIPART              0
#endif

/** Buffer size for one part header line (http_multipart.c). Longer lines
 * are cut; HTTP_MULTIPART_FLAG_TRUNCATED is set if this affects
 * Content-Disposition or Content-Type. */
#if !defined HTTP_MULTIPART_MAX_HDR_LINE || defined __DOXYGEN__
#define HTTP_MULTIPART_MAX_HDR_LINE       160
#endif

/** Maximum length of a form field name (http_multipart.c) */
#if !defined HTTP_MULTIPART_MAX_NAME || defined __DOXYGEN__
#define HTTP_MULTIPART_MAX_NAME           32
#endif

/** Maximum length of a file name (http_multipart.c) */
#if !defined HTTP_MULTIPART_MAX_FILENAME || defined __DOXYGEN__
#define HTTP_MULTIPART_MAX_FILENAME       64
#endif

/** Maximum length of a part Content-Type (http_multipart.c) */
#if !defined HTTP_MULTIPART_MAX_CONTENT_TYPE || defined __DOXYGEN__
#define HTTP_MULTIPART_MAX_CONTENT_TYPE   48
#endif

/** Set this to 1 to compile httpd_upload.c: file upload by POST with
 * multipart/form-data. Files are passed to writer callbacks selected by
 * file name (see httpd_upload_set_routes()). Requires
 * LWIP_HTTPD_POST_DISPATCH and LWIP_HTTPD_MULTIPART.
 */
#if !defined LWIP_HTTPD_UPLOAD || defined __DOXYGEN__
#define LWIP_HTTPD_UPLOAD                 0
#endif

/** Default URI for uploads; the URI itself and URIs below it
 * ("/upload/name.bin") are accepted, see httpd_upload_set_uri(). */
#if !defined HTTPD_UPLOAD_URI || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI                  "/upload"
#endif

/** Number of uploads in progress at the same time */
#if !defined HTTPD_UPLOAD_MAX_SESSIONS || defined __DOXYGEN__
#define HTTPD_UPLOAD_MAX_SESSIONS         1
#endif

/** Maximum Content-Length of an upload request (0: no limit) */
#if !defined HTTPD_UPLOAD_MAX_LEN || defined __DOXYGEN__
#define HTTPD_UPLOAD_MAX_LEN              0
#endif

/** Response URI after a successful upload */
#if !defined HTTPD_UPLOAD_URI_OK || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_OK               "/204.html"
#endif

/** Response URI for a malformed upload request or body */
#if !defined HTTPD_UPLOAD_URI_BAD_REQUEST || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_BAD_REQUEST      "/400.html"
#endif

/** Response URI if the request is longer than HTTPD_UPLOAD_MAX_LEN */
#if !defined HTTPD_UPLOAD_URI_TOO_LARGE || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_TOO_LARGE        "/413.html"
#endif

/** Response URI if the request is not multipart or no writer accepts the file name */
#if !defined HTTPD_UPLOAD_URI_UNSUPPORTED || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_UNSUPPORTED      "/415.html"
#endif

/** Response URI if a writer fails */
#if !defined HTTPD_UPLOAD_URI_ERROR || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_ERROR            "/500.html"
#endif

/** Response URI if HTTPD_UPLOAD_MAX_SESSIONS uploads are in progress */
#if !defined HTTPD_UPLOAD_URI_BUSY || defined __DOXYGEN__
#define HTTPD_UPLOAD_URI_BUSY             "/503.html"
#endif

/* The maximum number of parameters that the CGI handler can be sent. */
#if !defined LWIP_HTTPD_MAX_CGI_PARAMETERS || defined __DOXYGEN__
#define LWIP_HTTPD_MAX_CGI_PARAMETERS 16
#endif

/** Set this to 1 to percent-decode CGI parameter names and values before
 * they are passed to the CGI handler (LWIP_HTTPD_CGI) or to
 * httpd_cgi_handler() (LWIP_HTTPD_CGI_SSI): "%XX" is converted to the byte
 * 0xXX and '+' to a space. The query string is split at '&' and '=' before
 * decoding, so encoded delimiters stay part of the name or value.
 * Malformed escapes and "%00" are passed on unchanged.
 * Default is 0: parameters are passed as received.
 */
#if !defined LWIP_HTTPD_CGI_DECODE_PARAMS || defined __DOXYGEN__
#define LWIP_HTTPD_CGI_DECODE_PARAMS  0
#endif

/** LWIP_HTTPD_SSI_MULTIPART==1: SSI handler function is called with 2 more
 * arguments indicating a counter for insert string that are too long to be
 * inserted at once: the SSI handler function must then set 'next_tag_part'
 * which will be passed back to it in the next call. */
#if !defined LWIP_HTTPD_SSI_MULTIPART || defined __DOXYGEN__
#define LWIP_HTTPD_SSI_MULTIPART    0
#endif

/* The maximum length of the string comprising the SSI tag name
 * ATTENTION: tags longer than this are ignored, not truncated!
 */
#if !defined LWIP_HTTPD_MAX_TAG_NAME_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_MAX_TAG_NAME_LEN 8
#endif

/* The maximum length of string that can be returned to replace any given tag
 * If this buffer is not long enough, use LWIP_HTTPD_SSI_MULTIPART.
 */
#if !defined LWIP_HTTPD_MAX_TAG_INSERT_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_MAX_TAG_INSERT_LEN 192
#endif

/** Set this to 1 to add a callback for HTTP headers processing.
 *
 * The httpd_headers_before_file_open() function is called for each HTTP GET
 * request received, before the file is opened.
 * The callback can parse headers and replace the URI for file to be opened.
 * It can also pass an object to httpd_headers_after_file_open() if it is
 * enabled (see below).
 */
#if !defined LWIP_HTTPD_HEADERS_BEFORE_FILE_OPEN || defined __DOXYGEN__
#define LWIP_HTTPD_HEADERS_BEFORE_FILE_OPEN 0
#endif

/** Maximum length of the filename to replace the original URI in the
 * httpd_headers_before_file_open() callback.
 * This buffer is allocated on the stack.
 */
#if !defined LWIP_HTTPD_HEADERS_URI_REPLACE_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_HEADERS_URI_REPLACE_LEN 63
#endif

/** Set this to 1 to add a callback for HTTP headers processing.
 *
 * The httpd_headers_after_file_open() function is called for each HTTP GET
 * request received, after the file is opened, and after CGI handling,
 * if it is enabled.
 * The callback can parse headers and store state in the file structure.
 */
#if !defined LWIP_HTTPD_HEADERS_AFTER_FILE_OPEN || defined __DOXYGEN__
#define LWIP_HTTPD_HEADERS_AFTER_FILE_OPEN 0
#endif

#if !defined LWIP_HTTPD_POST_MANUAL_WND || defined __DOXYGEN__
#define LWIP_HTTPD_POST_MANUAL_WND  0
#endif

/** This string is passed in the HTTP header as "Server: " */
#if !defined HTTPD_SERVER_AGENT || defined __DOXYGEN__
#define HTTPD_SERVER_AGENT "lwIP/" LWIP_VERSION_STRING " (http://savannah.nongnu.org/projects/lwip)"
#endif

/** Set this to 1 if you want to include code that creates HTTP headers
 * at runtime. Default is off: HTTP headers are then created statically
 * by the makefsdata tool. Static headers mean smaller code size, but
 * the (readonly) fsdata will grow a bit as every file includes the HTTP
 * header. */
#if !defined LWIP_HTTPD_DYNAMIC_HEADERS || defined __DOXYGEN__
#define LWIP_HTTPD_DYNAMIC_HEADERS 0
#endif

/** Set this to 1 to accept the OPTIONS method (e.g. CORS preflight requests
 * sent by browsers before cross-origin requests with non-simple headers).
 *
 * With this off (default), OPTIONS is answered like any other unsupported
 * method ("501 Not Implemented").
 *
 * With this on, an OPTIONS request is answered without opening a file and
 * without calling the POST callbacks:
 * - if a hook is registered with @ref httpd_set_options_hook, it can write
 *   the complete response head (e.g. to echo the request "Origin" from an
 *   allow-list or to reject unknown URIs);
 * - otherwise (or if the hook returns 0) httpd answers "204 No Content"
 *   with an "Allow: " @ref LWIP_HTTPD_CORS_ALLOW_METHODS header and, with
 *   @ref LWIP_HTTPD_CORS, the CORS preflight headers.
 *
 * A request body sent with OPTIONS is ignored (the connection is closed after
 * the answer if the request announced a body).
 */
#if !defined LWIP_HTTPD_SUPPORT_OPTIONS || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_OPTIONS 0
#endif

/** Maximum length of the response head an OPTIONS hook can write (see
 * @ref httpd_set_options_hook). The buffer is allocated from the heap
 * while the answer is sent.
 */
#if !defined LWIP_HTTPD_OPTIONS_RSP_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_OPTIONS_RSP_LEN 384
#endif

/** Set this to 1 to enable built-in CORS (cross-origin resource sharing)
 * answers:
 * - the built-in OPTIONS answer (needs @ref LWIP_HTTPD_SUPPORT_OPTIONS)
 *   carries "Access-Control-Allow-Origin", "Access-Control-Allow-Methods",
 *   "Access-Control-Allow-Headers" and "Access-Control-Max-Age";
 * - responses whose headers httpd generates itself (needs
 *   @ref LWIP_HTTPD_DYNAMIC_HEADERS: files without included headers, error
 *   pages without included headers, the default 404 page, the response URI
 *   of a POST request) carry "Access-Control-Allow-Origin".
 *
 * httpd never adds the header to a file that carries its own HTTP headers
 * (FS_FILE_FLAGS_HEADER_INCLUDED, e.g. files built by makefsdata without
 * "-h" or custom files with prebuilt headers): such files must contain the
 * header themselves if they need it, so it is never sent twice.
 */
#if !defined LWIP_HTTPD_CORS || defined __DOXYGEN__
#define LWIP_HTTPD_CORS 0
#endif

/** Value of the "Access-Control-Allow-Origin" header added by
 * @ref LWIP_HTTPD_CORS (a string literal). Note that browsers reject "*"
 * for requests with credentials: use an OPTIONS hook to echo a specific origin
 * in that case.
 */
#if !defined LWIP_HTTPD_CORS_ALLOW_ORIGIN || defined __DOXYGEN__
#define LWIP_HTTPD_CORS_ALLOW_ORIGIN "*"
#endif

/** Value of the "Access-Control-Allow-Methods" header of the built-in OPTIONS
 * answer (a string literal). Also used for its "Allow" header.
 */
#if !defined LWIP_HTTPD_CORS_ALLOW_METHODS || defined __DOXYGEN__
#define LWIP_HTTPD_CORS_ALLOW_METHODS "GET, POST, OPTIONS"
#endif

/** Value of the "Access-Control-Allow-Headers" header of the built-in OPTIONS
 * answer (a string literal).
 */
#if !defined LWIP_HTTPD_CORS_ALLOW_HEADERS || defined __DOXYGEN__
#define LWIP_HTTPD_CORS_ALLOW_HEADERS "Authorization, Content-Type"
#endif

/** Value of the "Access-Control-Max-Age" header of the built-in OPTIONS
 * answer in seconds (a plain decimal number, it is converted to a string by
 * the preprocessor).
 */
#if !defined LWIP_HTTPD_CORS_MAX_AGE || defined __DOXYGEN__
#define LWIP_HTTPD_CORS_MAX_AGE 86400
#endif

#if !defined HTTPD_DEBUG || defined __DOXYGEN__
#define HTTPD_DEBUG         LWIP_DBG_OFF
#endif

/** Set this to 1 to use a memp pool for allocating
 * struct http_state instead of the heap.
 * If enabled, you'll need to define MEMP_NUM_PARALLEL_HTTPD_CONNS
 * (and MEMP_NUM_PARALLEL_HTTPD_SSI_CONNS for SSI) to set the size of
 * the pool(s).
 */
#if !defined HTTPD_USE_MEM_POOL || defined __DOXYGEN__
#define HTTPD_USE_MEM_POOL  0
#endif

/** The server port for HTTPD to use */
#if !defined HTTPD_SERVER_PORT || defined __DOXYGEN__
#define HTTPD_SERVER_PORT                   LWIP_IANA_PORT_HTTP
#endif

/** The https server port for HTTPD to use */
#if !defined HTTPD_SERVER_PORT_HTTPS || defined __DOXYGEN__
#define HTTPD_SERVER_PORT_HTTPS             LWIP_IANA_PORT_HTTPS
#endif

/** Enable https support? */
#if !defined HTTPD_ENABLE_HTTPS || defined __DOXYGEN__
#define HTTPD_ENABLE_HTTPS                  0
#endif

/** Maximum retries before the connection is aborted/closed.
 * - number of times pcb->poll is called -> default is 4*500ms = 2s;
 * - reset when pcb->sent is called
 */
#if !defined HTTPD_MAX_RETRIES || defined __DOXYGEN__
#define HTTPD_MAX_RETRIES                   4
#endif

/** The poll delay is X*500ms */
#if !defined HTTPD_POLL_INTERVAL || defined __DOXYGEN__
#define HTTPD_POLL_INTERVAL                 4
#endif

/** Priority for tcp pcbs created by HTTPD (very low by default).
 *  Lower priorities get killed first when running out of memory.
 */
#if !defined HTTPD_TCP_PRIO || defined __DOXYGEN__
#define HTTPD_TCP_PRIO                      TCP_PRIO_MIN
#endif

/** Set this to 1 to enable timing each file sent */
#if !defined LWIP_HTTPD_TIMING || defined __DOXYGEN__
#define LWIP_HTTPD_TIMING                   0
#endif
/** Set this to 1 to enable timing each file sent */
#if !defined HTTPD_DEBUG_TIMING || defined __DOXYGEN__
#define HTTPD_DEBUG_TIMING                  LWIP_DBG_OFF
#endif

/** Set this to one to show error pages when parsing a request fails instead
    of simply closing the connection. */
#if !defined LWIP_HTTPD_SUPPORT_EXTSTATUS || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_EXTSTATUS        0
#endif

/** Set this to 0 to drop support for HTTP/0.9 clients (to save some bytes) */
#if !defined LWIP_HTTPD_SUPPORT_V09 || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_V09              1
#endif

/** Set this to 1 to enable HTTP/1.1 persistent connections.
 * ATTENTION: If the generated file system includes HTTP headers, these must
 * include the "Connection: keep-alive" header (pass argument "-11" to makefsdata).
 */
#if !defined LWIP_HTTPD_SUPPORT_11_KEEPALIVE || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_11_KEEPALIVE     0
#endif

/** Set this to 1 to enable the WebSocket (RFC 6455) server extension
 * (httpd_ws.c, see lwip/apps/httpd_ws.h). A request carrying
 * "Upgrade: websocket" for a registered URI is upgraded instead of being
 * served from the file system. Requires LWIP_TCP and LWIP_CALLBACK_API.
 */
#if !defined LWIP_HTTPD_SUPPORT_WEBSOCKET || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_WEBSOCKET        0
#endif

/** SHA-1 function used for the Sec-WebSocket-Accept value.
 * Signature: void f(const u8_t *input, u16_t len, u8_t *digest20).
 * Defaults to the small built-in implementation; define it in lwipopts.h to
 * reuse an existing one (e.g. a wrapper around mbedtls_sha1()).
 */
#if !defined LWIP_HTTPD_WS_SHA1 || defined __DOXYGEN__
#define LWIP_HTTPD_WS_SHA1(input, len, digest) httpd_ws_sha1(input, len, digest)
#endif

/** Maximum number of simultaneous WebSocket connections (memory pool size).
 * Each upgraded connection also keeps its httpd connection state. */
#if !defined MEMP_NUM_PARALLEL_HTTPD_WEBSOCKET_CONNS || defined __DOXYGEN__
#define MEMP_NUM_PARALLEL_HTTPD_WEBSOCKET_CONNS 4
#endif

/** Size of the per-connection reassembly buffer (allocated with mem_malloc()
 * on upgrade) for handlers using the flat msg_cb. Messages larger than this
 * are rejected with close code 1009. Not allocated for msg_pbuf_cb handlers.
 */
#if !defined LWIP_HTTPD_WS_RX_BUF_SIZE || defined __DOXYGEN__
#define LWIP_HTTPD_WS_RX_BUF_SIZE           4096
#endif

/** Maximum size of a received message (sum of all fragments), for both
 * receive modes; larger messages are rejected with close code 1009.
 * Must not exceed 65535 (a message is delivered as one pbuf chain).
 */
#if !defined LWIP_HTTPD_WS_MAX_MSG_SIZE || defined __DOXYGEN__
#define LWIP_HTTPD_WS_MAX_MSG_SIZE          LWIP_HTTPD_WS_RX_BUF_SIZE
#endif

/** Set this to 1 to validate the UTF-8 encoding of received text messages
 * and close reasons (close code 1007 on error), as required by RFC 6455 8.1.
 */
#if !defined LWIP_HTTPD_WS_UTF8_CHECK || defined __DOXYGEN__
#define LWIP_HTTPD_WS_UTF8_CHECK            1
#endif

/** Set this to 1 to let the server send a PING on idle connections and close
 * connections that do not answer. With 0, an idle WebSocket connection is
 * kept open until the peer or TCP closes it.
 */
#if !defined LWIP_HTTPD_WS_SERVER_PING_ENABLE || defined __DOXYGEN__
#define LWIP_HTTPD_WS_SERVER_PING_ENABLE    1
#endif

/** Number of httpd polls (HTTPD_POLL_INTERVAL) without received data after
 * which a PING is sent (default 15 polls = 30 s with the default interval). */
#if !defined LWIP_HTTPD_WS_PING_INTERVAL_POLLS || defined __DOXYGEN__
#define LWIP_HTTPD_WS_PING_INTERVAL_POLLS   15
#endif

/** Number of further polls to wait for any data (normally the PONG) after a
 * PING before the connection is closed. */
#if !defined LWIP_HTTPD_WS_PONG_TIMEOUT_POLLS || defined __DOXYGEN__
#define LWIP_HTTPD_WS_PONG_TIMEOUT_POLLS    5
#endif

/** Number of polls to wait for the peer's Close frame after the server sent
 * one (httpd_ws_close()) before the TCP connection is closed anyway. */
#if !defined LWIP_HTTPD_WS_CLOSE_TIMEOUT_POLLS || defined __DOXYGEN__
#define LWIP_HTTPD_WS_CLOSE_TIMEOUT_POLLS   2
#endif

/** Set this to 1 to enable httpd_ws_send_pbuf(): send a pbuf chain without
 * copying the payload (the payload is referenced by TCP until it is
 * acknowledged). Needs MEMP_NUM_PBUF and MEMP_NUM_TCP_SEG for about
 * LWIP_HTTPD_WS_TX_PBUF_QUEUELEN / 2 segments per connection using it.
 */
#if !defined LWIP_HTTPD_WS_TX_PBUF || defined __DOXYGEN__
#define LWIP_HTTPD_WS_TX_PBUF               0
#endif

/** Upper limit for the TCP send queue length (altcp_sndqueuelen() units) of a
 * connection when httpd_ws_send_pbuf() queues referenced data. Every MSS-sized
 * piece takes 2 units. Keeps the use of MEMP_PBUF and MEMP_TCP_SEG bounded;
 * must not exceed TCP_SND_QUEUELEN. */
#if !defined LWIP_HTTPD_WS_TX_PBUF_QUEUELEN || defined __DOXYGEN__
#define LWIP_HTTPD_WS_TX_PBUF_QUEUELEN      16
#endif

/** Maximum length of "user:password" for httpd_ws_set_basic_auth(). */
#if !defined LWIP_HTTPD_WS_BASIC_AUTH_MAX || defined __DOXYGEN__
#define LWIP_HTTPD_WS_BASIC_AUTH_MAX        64
#endif

/** Set this to 1 to support HTTP request coming in in multiple packets/pbufs */
#if !defined LWIP_HTTPD_SUPPORT_REQUESTLIST || defined __DOXYGEN__
#define LWIP_HTTPD_SUPPORT_REQUESTLIST      1
#endif

#if LWIP_HTTPD_SUPPORT_REQUESTLIST
/** Number of rx pbufs to enqueue to parse an incoming request (up to the first
    newline) */
#if !defined LWIP_HTTPD_REQ_QUEUELEN || defined __DOXYGEN__
#define LWIP_HTTPD_REQ_QUEUELEN             5
#endif

/** Number of (TCP payload-) bytes (in pbufs) to enqueue to parse and incoming
    request (up to the first double-newline) */
#if !defined LWIP_HTTPD_REQ_BUFSIZE || defined __DOXYGEN__
#define LWIP_HTTPD_REQ_BUFSIZE              LWIP_HTTPD_MAX_REQ_LENGTH
#endif

/** Defines the maximum length of a HTTP request line (up to the first CRLF,
    copied from pbuf into this a global buffer when pbuf- or packet-queues
    are received - otherwise the input pbuf is used directly) */
#if !defined LWIP_HTTPD_MAX_REQ_LENGTH || defined __DOXYGEN__
#define LWIP_HTTPD_MAX_REQ_LENGTH           LWIP_MIN(1023, (LWIP_HTTPD_REQ_QUEUELEN * PBUF_POOL_BUFSIZE))
#endif
#endif /* LWIP_HTTPD_SUPPORT_REQUESTLIST */

/** This is the size of a static buffer used when URIs end with '/'.
 * In this buffer, the directory requested is concatenated with all the
 * configured default file names.
 * Set to 0 to disable checking default filenames on non-root directories.
 */
#if !defined LWIP_HTTPD_MAX_REQUEST_URI_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_MAX_REQUEST_URI_LEN      63
#endif

/** Maximum length of the filename to send as response to a POST request,
 * filled in by the application when a POST is finished.
 */
#if !defined LWIP_HTTPD_POST_MAX_RESPONSE_URI_LEN || defined __DOXYGEN__
#define LWIP_HTTPD_POST_MAX_RESPONSE_URI_LEN 63
#endif

/** Set this to 0 to not send the SSI tag (default is on, so the tag will
 * be sent in the HTML page */
#if !defined LWIP_HTTPD_SSI_INCLUDE_TAG || defined __DOXYGEN__
#define LWIP_HTTPD_SSI_INCLUDE_TAG           1
#endif

/** Set this to 1 to call tcp_abort when tcp_close fails with memory error.
 * This can be used to prevent consuming all memory in situations where the
 * HTTP server has low priority compared to other communication. */
#if !defined LWIP_HTTPD_ABORT_ON_CLOSE_MEM_ERROR || defined __DOXYGEN__
#define LWIP_HTTPD_ABORT_ON_CLOSE_MEM_ERROR  0
#endif

/** Set this to 1 to kill the oldest connection when running out of
 * memory for 'struct http_state' or 'struct http_ssi_state'.
 * ATTENTION: This puts all connections on a linked list, so may be kind of slow.
 */
#if !defined LWIP_HTTPD_KILL_OLD_ON_CONNECTIONS_EXCEEDED || defined __DOXYGEN__
#define LWIP_HTTPD_KILL_OLD_ON_CONNECTIONS_EXCEEDED 0
#endif

/** Set this to 1 to send URIs without extension without headers
 * (who uses this at all??) */
#if !defined LWIP_HTTPD_OMIT_HEADER_FOR_EXTENSIONLESS_URI || defined __DOXYGEN__
#define LWIP_HTTPD_OMIT_HEADER_FOR_EXTENSIONLESS_URI 0
#endif

/** Default: Tags are sent from struct http_state and are therefore volatile */
#if !defined HTTP_IS_TAG_VOLATILE || defined __DOXYGEN__
#define HTTP_IS_TAG_VOLATILE(ptr) TCP_WRITE_FLAG_COPY
#endif

/* By default, the httpd is limited to send 2*pcb->mss to keep resource usage low
   when http is not an important protocol in the device. */
#if !defined HTTPD_LIMIT_SENDING_TO_2MSS || defined __DOXYGEN__
#define HTTPD_LIMIT_SENDING_TO_2MSS 1
#endif

/* Define this to a function that returns the maximum amount of data to enqueue.
   The function have this signature: u16_t fn(struct altcp_pcb* pcb);
   The best place to define this is the hooks file (@see LWIP_HOOK_FILENAME) */
#if !defined HTTPD_MAX_WRITE_LEN || defined __DOXYGEN__
#if HTTPD_LIMIT_SENDING_TO_2MSS
#define HTTPD_MAX_WRITE_LEN(pcb)    ((u16_t)(2 * altcp_mss(pcb)))
#endif
#endif

/*------------------- FS OPTIONS -------------------*/

/** Set this to 1 and provide the functions:
 * - "int fs_open_custom(struct fs_file *file, const char *name)"
 *    Called first for every opened file to allow opening files
 *    that are not included in fsdata(_custom).c
 * - "void fs_close_custom(struct fs_file *file)"
 *    Called to free resources allocated by fs_open_custom().
 */
#if !defined LWIP_HTTPD_CUSTOM_FILES || defined __DOXYGEN__
#define LWIP_HTTPD_CUSTOM_FILES       0
#endif

/** Set this to 1 (requires LWIP_HTTPD_CUSTOM_FILES) to let several modules
 * provide custom files at the same time. fs.c then implements the
 * fs_*_custom() functions itself and dispatches to a list of
 * struct fs_custom_provider registered with fs_custom_provider_register().
 * Providers can be asked before or after the files in fsdata, so a
 * provider of fallback pages (e.g. error pages) does not hide files in
 * fsdata. The application must not define fs_open_custom() etc. then.
 */
#if !defined LWIP_HTTPD_CUSTOM_FILE_PROVIDERS || defined __DOXYGEN__
#define LWIP_HTTPD_CUSTOM_FILE_PROVIDERS  0
#endif

/** Set this to 1 to compile httpd_status_pages.c: short, complete HTTP
 * responses (status line, headers and body) served from memory for exact
 * URIs such as "/404.html" or "/503.html", see httpd_status_pages_init().
 * They are asked after fsdata, so files in fsdata still take precedence.
 * With @ref LWIP_HTTPD_CORS, the pages built with HTTPD_STATUS_PAGE() carry
 * "Access-Control-Allow-Origin: " @ref LWIP_HTTPD_CORS_ALLOW_ORIGIN.
 * Requires LWIP_HTTPD_CUSTOM_FILES and LWIP_HTTPD_CUSTOM_FILE_PROVIDERS.
 */
#if !defined LWIP_HTTPD_STATUS_PAGES || defined __DOXYGEN__
#define LWIP_HTTPD_STATUS_PAGES           0
#endif

/** Set this to 1 to let httpd_status_pages_init() add default pages for
 * "/204.html", "/400.html", "/404.html", "/413.html", "/415.html",
 * "/500.html", "/501.html" and "/503.html".
 */
#if !defined LWIP_HTTPD_STATUS_PAGES_DEFAULTS || defined __DOXYGEN__
#define LWIP_HTTPD_STATUS_PAGES_DEFAULTS  1
#endif

/** Set this to 1 to support fs_read() to dynamically read file data.
 * Without this (default=off), only one-block files are supported,
 * and the contents must be ready after fs_open().
 */
#if !defined LWIP_HTTPD_DYNAMIC_FILE_READ || defined __DOXYGEN__
#define LWIP_HTTPD_DYNAMIC_FILE_READ  0
#endif

/** Set this to 1 to include an application state argument per file
 * that is opened. This allows to keep a state per connection/file.
 */
#if !defined LWIP_HTTPD_FILE_STATE || defined __DOXYGEN__
#define LWIP_HTTPD_FILE_STATE         0
#endif

/** Set this to 1 to add the pextension field to the fs_file structure.
 * This is included here to retain compatibility with legacy code that
 * relies on the presence of the pextension field.
 * New code should use LWIP_HTTPD_FILE_STATE instead.
 * This option may be removed in a future version of lwip.
 */
#if !defined LWIP_HTTPD_FILE_EXTENSION || defined __DOXYGEN__
#define LWIP_HTTPD_FILE_EXTENSION     0
#endif

/** HTTPD_PRECALCULATED_CHECKSUM==1: include precompiled checksums for
 * predefined (MSS-sized) chunks of the files to prevent having to calculate
 * the checksums at runtime. */
#if !defined HTTPD_PRECALCULATED_CHECKSUM || defined __DOXYGEN__
#define HTTPD_PRECALCULATED_CHECKSUM  0
#endif

/** LWIP_HTTPD_FS_ASYNC_READ==1: support asynchronous read operations
 * (fs_read_async returns FS_READ_DELAYED and calls a callback when finished).
 */
#if !defined LWIP_HTTPD_FS_ASYNC_READ || defined __DOXYGEN__
#define LWIP_HTTPD_FS_ASYNC_READ      0
#endif

/** Filename (including path) to use as FS data file */
#if !defined HTTPD_FSDATA_FILE || defined __DOXYGEN__
/* HTTPD_USE_CUSTOM_FSDATA: Compatibility with deprecated lwIP option */
#if defined(HTTPD_USE_CUSTOM_FSDATA) && (HTTPD_USE_CUSTOM_FSDATA != 0)
#define HTTPD_FSDATA_FILE "fsdata_custom.c"
#else
#define HTTPD_FSDATA_FILE "fsdata.c"
#endif
#endif

/**
 * @}
 */

#endif /* LWIP_HDR_APPS_HTTPD_OPTS_H */
