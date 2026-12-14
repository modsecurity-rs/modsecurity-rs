# syntax=docker/dockerfile:1
#
# nginx with the ModSecurity module of this repository (the Rust port of
# ModSecurity-nginx, with the engine linked in: one .so, no
# libmodsecurity.so.3), on the official nginx image.
#
# The image's nginx (and nginx-debug) is rebuilt from the same source with
# the configure arguments of the official binary, plus nginx-ssl-fingerprint
# (https://github.com/phuslu/nginx-ssl-fingerprint: the JA3, JA4 and HTTP/2
# fingerprints of a client as nginx variables). That module needs patches to
# nginx and to OpenSSL, so OpenSSL is built from source, patched, and linked
# into nginx (in the place of Debian's libssl3). The fields the nginx patch
# adds are at the end of their structures, and the configure arguments are
# the official ones, so the image's other modules (acme, njs, ...) still
# load; they take OpenSSL from nginx, which exports all of it.
#
# The ModSecurity module is built against that same nginx tree. The build
# stage is the official image, so the module links the system libraries it
# finds at run time.
#
#   docker build -f docker/nginx/Dockerfile -t nginx-modsecurity .
#   docker build -f docker/nginx/Dockerfile --build-arg NGINX_VERSION=1.30.9 .
#
# The module is loaded, and ModSecurity is off until a server or location
# turns it on (see docker/nginx/README.md). `modsec-audit-decrypt` reads an
# encrypted JSON audit log (SecAuditLogEncryptedParts), and `jq` the JSON
# entries.

ARG NGINX_VERSION=1.30.9
# The engine uses libxml2 2.14 API (xmlCtxtGetOptions); Debian's is 2.9 (12)
# or 2.12 (13). This one is built here and shipped as libxml2.so.16, which
# does not clash with the system's libxml2.so.2 (nginx's XSLT module).
ARG LIBXML2_VERSION=2.14.6
ARG LIBXML2_SHA256=7ce458a0affeb83f0b55f1f4f9e0e55735dbfc1a9de124ee86fb4a66b597203a
# OpenSSL for nginx: the 3.5 LTS release the official image runs, checked
# against the checksum OpenSSL publishes.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
# nginx-ssl-fingerprint, pinned to a commit, and the patches of it to apply:
# the newest ones of the same nginx and OpenSSL branches (it has none for
# 1.30.9 or 3.5.10; these apply to them unchanged).
ARG SSL_FINGERPRINT_COMMIT=3c58abe184de0d28b5cec12f3c9dc2280105a20a
ARG SSL_FINGERPRINT_NGINX_PATCH=release-1.30.7
ARG SSL_FINGERPRINT_OPENSSL_PATCH=openssl-3.5.6

FROM nginx:${NGINX_VERSION} AS build
ARG NGINX_VERSION
ARG LIBXML2_VERSION
ARG LIBXML2_SHA256
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ARG SSL_FINGERPRINT_COMMIT
ARG SSL_FINGERPRINT_NGINX_PATCH
ARG SSL_FINGERPRINT_OPENSSL_PATCH
# The engine's system libraries (PCRE2; libxml2 below; Lua and LMDB are
# vendored by their crates, ssdeep is in Rust), libclang for ngx-rust's
# bindgen, what nginx's ./configure needs (PCRE2, zlib), and git, patch and
# perl for nginx-ssl-fingerprint and OpenSSL.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils build-essential pkg-config libclang-dev \
        libpcre2-dev zlib1g-dev git patch perl \
    && rm -rf /var/lib/apt/lists/*
# libxml2, checked against the checksum GNOME publishes, into /usr/local.
RUN curl -fsSL -o /tmp/libxml2.tar.xz \
        "https://download.gnome.org/sources/libxml2/${LIBXML2_VERSION%.*}/libxml2-${LIBXML2_VERSION}.tar.xz" \
    && echo "${LIBXML2_SHA256}  /tmp/libxml2.tar.xz" | sha256sum -c - \
    && tar xJf /tmp/libxml2.tar.xz -C /usr/src \
    && cd "/usr/src/libxml2-${LIBXML2_VERSION}" \
    && ./configure --prefix=/usr/local --without-python --disable-static > /dev/null \
    && make -j"$(nproc)" > /dev/null \
    && make install > /dev/null
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH=/root/.cargo/bin:$PATH
# nginx-ssl-fingerprint, and OpenSSL with its patch.
RUN git clone -q https://github.com/phuslu/nginx-ssl-fingerprint /usr/src/nginx-ssl-fingerprint \
    && git -C /usr/src/nginx-ssl-fingerprint checkout -q "${SSL_FINGERPRINT_COMMIT}" \
    && curl -fsSL -o /tmp/openssl.tar.gz \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/openssl.tar.gz -C /usr/src \
    && patch -p1 -d "/usr/src/openssl-${OPENSSL_VERSION}" \
        < "/usr/src/nginx-ssl-fingerprint/patches/${SSL_FINGERPRINT_OPENSSL_PATCH}.patch"
# nginx, patched, configured as the official binary (`nginx -V` of this
# image) with the fingerprint module and that OpenSSL: objs/ for nginx, and
# objs-debug/ for nginx-debug, which the official one also is (--with-debug).
# OpenSSL is built once, by the first make (nginx's rule for it depends on
# the Makefile, so the second one would build it again: its ssl.h is made
# newer), as nginx builds it but with
# threads and with Debian's OPENSSLDIR (its openssl.cnf and the system CA
# certificates); --whole-archive puts all of it into nginx, which exports
# its symbols (-Wl,-E, as for any nginx with dynamic modules), so that
# modules can take what nginx itself does not use.
# The ModSecurity module binds to objs/: HTTP/2 must be in the tree it is
# built against (without it the module takes every response for an HTTP/1.x
# one, and phase 3 sees the Connection and Transfer-Encoding headers of
# HTTP/1.1 in HTTP/2 responses).
RUN curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" | tar xz -C /usr/src \
    && cd "/usr/src/nginx-${NGINX_VERSION}" \
    && patch -p1 < "/usr/src/nginx-ssl-fingerprint/patches/${SSL_FINGERPRINT_NGINX_PATCH}.patch" \
    && args=$(nginx -V 2>&1 | sed -n 's/^configure arguments: //p') \
    && for build in objs objs-debug; do \
        debug=; [ "$build" = objs ] || debug=--with-debug; \
        eval "./configure $args $debug --builddir=$build \
            --with-openssl=/usr/src/openssl-${OPENSSL_VERSION} \
            --with-openssl-opt='threads --openssldir=/usr/lib/ssl' \
            --add-module=/usr/src/nginx-ssl-fingerprint" > /dev/null \
        && sed -i 's#\([^ ]*/\.openssl/lib/libssl\.a\)#-Wl,--whole-archive \1#; s#\([^ ]*/\.openssl/lib/libcrypto\.a\)#\1 -Wl,--no-whole-archive#' "$build/Makefile" \
        && grep -q -- '--whole-archive' "$build/Makefile" \
        && { [ "$build" = objs ] || touch "/usr/src/openssl-${OPENSSL_VERSION}/.openssl/include/openssl/ssl.h"; } \
        && make -f "$build/Makefile" -j"$(nproc)" > /dev/null \
        || exit 1; \
    done \
    && objs/nginx -V 2>&1 | grep -q "built with OpenSSL ${OPENSSL_VERSION}"
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    export NGINX_SOURCE_DIR="/usr/src/nginx-${NGINX_VERSION}" \
        NGINX_BUILD_DIR="/usr/src/nginx-${NGINX_VERSION}/objs" \
        RUSTFLAGS="-L native=/usr/local/lib" \
    && cargo build --release --locked -p modsecurity-nginx \
    && cargo build --release --locked -p modsecurity --bin modsec-audit-decrypt \
    && cp target/release/libngx_http_modsecurity_module.so /ngx_http_modsecurity_module.so \
    && cp target/release/modsec-audit-decrypt /modsec-audit-decrypt

FROM nginx:${NGINX_VERSION}
ARG NGINX_VERSION
LABEL org.opencontainers.image.description="nginx ${NGINX_VERSION} with the ModSecurity module of modsecurity-rs (a Rust implementation of libmodsecurity v3) and nginx-ssl-fingerprint"
LABEL org.opencontainers.image.licenses="Apache-2.0"
# PCRE2 comes with the image; libxml2 2.14 is the one built above.
COPY --from=build /usr/local/lib/libxml2.so.16* /usr/local/lib/
RUN ldconfig
COPY --from=build /ngx_http_modsecurity_module.so /usr/lib/nginx/modules/
# nginx and nginx-debug with the fingerprint module (the official package's
# files are replaced: an upgrade of the nginx package would put the official
# ones back), and the license of nginx-ssl-fingerprint.
COPY --from=build /usr/src/nginx-${NGINX_VERSION}/objs/nginx /usr/sbin/nginx
COPY --from=build /usr/src/nginx-${NGINX_VERSION}/objs-debug/nginx /usr/sbin/nginx-debug
COPY --from=build /usr/src/nginx-ssl-fingerprint/LICENSE /usr/share/doc/nginx-ssl-fingerprint/LICENSE
# The audit log tools: modsec-audit-decrypt (built above, with the same
# libraries as the module) and jq.
RUN apt-get update \
    && apt-get install -y --no-install-recommends jq \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /modsec-audit-decrypt /usr/local/bin/
RUN modsec-audit-decrypt --help > /dev/null && jq --version && command -v curl > /dev/null
# A base configuration to include (DetectionOnly), with the unicode map it
# names.
COPY modsecurity.conf-recommended /etc/nginx/modsecurity/modsecurity.conf
COPY unicode.mapping /etc/nginx/modsecurity/unicode.mapping
# The rules for SecOpenApiSpec (docs/openapi.md), to include after it.
COPY rules/openapi.conf /etc/nginx/modsecurity/openapi.conf
# The JavaScript challenge (docs/challenge.md): the rules, the nginx snippet
# to include in a server block, the page's script, the crawlers' networks
# and the script that refreshes them (curl, jq). The key is made at the
# first start unless one is mounted.
COPY rules/challenge.conf /etc/nginx/modsecurity/challenge.conf
COPY rules/challenge/challenge.js rules/challenge/nginx.conf rules/challenge/crawlers.data rules/challenge/update.sh \
     /etc/nginx/modsecurity/challenge/
COPY docker/nginx/40-modsecurity-challenge-key.sh /docker-entrypoint.d/
# Loaded for every configuration; checked here, so that an image whose
# module nginx refuses is never built.
RUN sed -i '1i load_module modules/ngx_http_modsecurity_module.so;' /etc/nginx/nginx.conf \
    && nginx -t
