FROM alpine:3.24

ENV PATH=/usr/local/bin:$PATH \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OLA_EG_DB_PATH=/data/ola.db

ARG RAILWAY_GIT_COMMIT_SHA=UNKNOWN
ARG OLA_SOURCE_COMMIT=UNKNOWN
LABEL org.opencontainers.image.revision=${OLA_SOURCE_COMMIT}
RUN set -eu; \
    if [ "$RAILWAY_GIT_COMMIT_SHA" != "UNKNOWN" ] && [ "$OLA_SOURCE_COMMIT" != "$RAILWAY_GIT_COMMIT_SHA" ]; then \
        echo "Build source SHA mismatch: OLA_SOURCE_COMMIT does not match RAILWAY_GIT_COMMIT_SHA" >&2; exit 1; \
    fi; \
    printf '%s\\n' "$OLA_SOURCE_COMMIT" | grep -Eq '^[0-9a-f]{40}
ENV OLA_BUILD_INFO_PATH=/app/ola-build-info.json \
    OLA_REQUIRE_BUILD_INFO=1

ARG PYTHON_VERSION=3.13.18
ARG PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68
ARG PYTHON_GPG_FINGERPRINT=7169605F62C751356D054A26A821E680E5FA6305

RUN set -eux; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates tzdata; \
    apk add --no-cache --virtual .build-deps \
        bluez-dev \
        bzip2-dev \
        dpkg-dev dpkg \
        findutils \
        g++ \
        gcc \
        gdbm-dev \
        gnupg \
        libc-dev \
        libffi-dev \
        libnsl-dev \
        libtirpc-dev \
        linux-headers \
        make \
        ncurses-dev \
        openssl-dev \
        pax-utils \
        python3 \
        readline-dev \
        sqlite-dev \
        tar \
        tcl-dev \
        tk \
        tk-dev \
        util-linux-dev \
        xz \
        xz-dev \
        zlib-dev \
    ; \
    wget -O /tmp/python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz"; \
    echo "$PYTHON_SHA256  /tmp/python.tar.xz" | sha256sum -c -; \
    wget -O /tmp/python.tar.xz.asc "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz.asc"; \
    export GNUPGHOME="$(mktemp -d)"; \
    gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$PYTHON_GPG_FINGERPRINT"; \
    actual_fingerprint="$(gpg --batch --with-colons --fingerprint "$PYTHON_GPG_FINGERPRINT" | awk -F: '$1 == "fpr" { print $10; exit }')"; \
    test "$actual_fingerprint" = "$PYTHON_GPG_FINGERPRINT"; \
    gpg --batch --verify /tmp/python.tar.xz.asc /tmp/python.tar.xz; \
    gpgconf --kill all; \
    rm -rf "$GNUPGHOME" /tmp/python.tar.xz.asc; \
    mkdir -p /usr/src/python; \
    tar --extract --directory /usr/src/python --strip-components=1 --file /tmp/python.tar.xz; \
    rm /tmp/python.tar.xz

WORKDIR /usr/src/python
COPY scripts/apply_expat_cve_patch.py /tmp/apply_expat_cve_patch.py
COPY scripts/verify_expat_duplicate_attlist.py /tmp/verify_expat_duplicate_attlist.py
COPY scripts/apply_expat_valueless_default_patch.py /tmp/apply_expat_valueless_default_patch.py
COPY scripts/verify_expat_valueless_default_attlist.py /tmp/verify_expat_valueless_default_attlist.py

RUN set -eux; \
    /usr/bin/python3 /tmp/apply_expat_cve_patch.py Modules/expat/xmlparse.c; \
    /usr/bin/python3 /tmp/apply_expat_valueless_default_patch.py Modules/expat/xmlparse.c; \
    patched_block="$(sed -n '/^defineAttribute(ELEMENT_TYPE/,/^}/p' Modules/expat/xmlparse.c)"; \
    printf '%s\n' "$patched_block" | grep -Fq 'NAMED *const nameFound'; \
    if printf '%s\n' "$patched_block" | grep -Fq 'if (value || isId)'; then echo 'Expat patch was not applied'; exit 1; fi; \
    ./configure \
        --enable-loadable-sqlite-extensions \
        --enable-option-checking=fatal \
        --enable-shared \
        --with-ensurepip; \
    nproc="$(nproc)"; \
    EXTRA_CFLAGS="-DTHREAD_STACK_SIZE=0x100000"; \
    LDFLAGS="${LDFLAGS:-} -Wl,--strip-all"; \
    arch="$(apk --print-arch)"; \
    case "$arch" in \
        x86_64|aarch64) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;; \
        *) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer" ;; \
    esac; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS"; \
    rm -f python; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS -Wl,-rpath='\$\$ORIGIN/../lib'" python; \
    make install; \
    /usr/local/bin/python3.13 --version; \
    /usr/local/bin/python3.13 /tmp/verify_expat_duplicate_attlist.py; \
    /usr/local/bin/python3.13 /tmp/verify_expat_valueless_default_attlist.py; \
    export PYTHONDONTWRITEBYTECODE=1; \
    find /usr/local -depth \
        \( \
            \( -type d -a \( -name test -o -name tests -o -name idle_test \) \) \
            -o \( -type f -a \( -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.a' \) \) \
        \) -exec rm -rf '{}' +; \
    find /usr/local -type f -executable -not \( -name '*tkinter*' \) \
        -exec scanelf --needed --nobanner --format '%n#p' '{}' ';' \
        | tr ',' '\n' \
        | sort -u \
        | awk 'system("[ -e /usr/local/lib/" $1 " ]") == 0 { next } { print "so:" $1 }' \
        | xargs -rt apk add --no-network --virtual .python-rundeps; \
    apk del --no-network .build-deps; \
    for package in python3 py3-pip py3-msgpack py3-setuptools py3-urllib3; do \
        if apk info -e "$package" >/dev/null 2>&1; then apk del --no-network "$package"; fi; \
    done; \
    if apk info -e python3 >/dev/null 2>&1; then echo "system Python remained after build-dependency cleanup"; exit 1; fi; \
    rm -rf /usr/src/python /tmp/apply_expat_cve_patch.py /tmp/verify_expat_duplicate_attlist.py /tmp/apply_expat_valueless_default_patch.py /tmp/verify_expat_valueless_default_attlist.py

RUN set -eux; \
    for src in idle3 pip3 pydoc3 python3 python3-config; do \
        dst="$(echo "$src" | tr -d 3)"; \
        [ -s "/usr/local/bin/$src" ]; \
        [ ! -e "/usr/local/bin/$dst" ]; \
        ln -svT "$src" "/usr/local/bin/$dst"; \
    done

WORKDIR /app
COPY requirements.txt ./
RUN set -eux; \
    python3.13 -m venv /opt/venv; \
    /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip; \
    /opt/venv/bin/python -m pip install --no-cache-dir --force-reinstall -r requirements.txt; \
    /opt/venv/bin/python -m pip check; \
    /opt/venv/bin/python -c "import cryptography, msgpack, psycopg, sqlalchemy; print('DEPENDENCY_VERSIONS', cryptography.__version__, msgpack.__version__, psycopg.__version__, sqlalchemy.__version__)"; \
    /opt/venv/bin/python -m pip uninstall -y pytest; \
    rm -rf /opt/venv/lib/python3.13/site-packages/pip \
           /opt/venv/lib/python3.13/site-packages/pip-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/setuptools \
           /opt/venv/lib/python3.13/site-packages/setuptools-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/wheel \
           /opt/venv/lib/python3.13/site-packages/wheel-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/pkg_resources; \
    rm -rf /usr/local/lib/python3.13/site-packages/pip \
           /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.13/site-packages/setuptools \
           /usr/local/lib/python3.13/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.13/site-packages/wheel \
           /usr/local/lib/python3.13/site-packages/wheel-*.dist-info \
           /usr/local/lib/python3.13/site-packages/pkg_resources \
           /usr/local/lib/python3.13/ensurepip; \
    rm -f /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.13 \
          /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13; \
    if [ -e /usr/local/lib/python3.13/ensurepip ] || [ -e /usr/local/lib/python3.13/site-packages/pip ]; then \
        echo "build-time pip/ensurepip artefacts remained in runtime image"; exit 1; \
    fi

ENV PATH=/opt/venv/bin:/usr/local/bin:$PATH

COPY app ./app
COPY scripts/apply_main_ruleset.py \
     scripts/check_codeql_sarif.py \
     scripts/migrate_postgres.py \
     scripts/wait_for_postgres_schema.py \
     scripts/project_continuity.py \
     scripts/run_paid_order_worker.py \
     scripts/staging_rehearsal.py \
     scripts/staging_verify.py \
     scripts/state_continuity_runtime.py \
     scripts/stress_runtime.py \
     scripts/verify_agent_runtime.py \
     scripts/verify_business_invoice.py \
     scripts/verify_decision_report.py \
     scripts/verify_nina_igor_gate.py \
     scripts/verify_nina_parallel_ollama.py \
     scripts/verify_provenance_runtime.py \
     scripts/verify_readme_claims.py \
     ./scripts/
COPY web ./web

RUN set -eux; \
    adduser -D -u 10001 -h /home/ola ola; \
    mkdir -p /data; \
    chown -R root:root /app; \
    chmod -R a-w /app; \
    chown -R ola:ola /data /home/ola

USER ola
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
 || { echo "OLA_SOURCE_COMMIT must be a full lowercase Git SHA" >&2; exit 1; }; \
    mkdir -p /app; \
    printf "{\"schema\":\"ola-build-info/v1\",\"source_commit\":\"%s\"}" "$OLA_SOURCE_COMMIT" > /app/ola-build-info.json
ENV OLA_BUILD_INFO_PATH=/app/ola-build-info.json \
    OLA_REQUIRE_BUILD_INFO=1

ARG PYTHON_VERSION=3.13.18
ARG PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68
ARG PYTHON_GPG_FINGERPRINT=7169605F62C751356D054A26A821E680E5FA6305

RUN set -eux; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates tzdata; \
    apk add --no-cache --virtual .build-deps \
        bluez-dev \
        bzip2-dev \
        dpkg-dev dpkg \
        findutils \
        g++ \
        gcc \
        gdbm-dev \
        gnupg \
        libc-dev \
        libffi-dev \
        libnsl-dev \
        libtirpc-dev \
        linux-headers \
        make \
        ncurses-dev \
        openssl-dev \
        pax-utils \
        python3 \
        readline-dev \
        sqlite-dev \
        tar \
        tcl-dev \
        tk \
        tk-dev \
        util-linux-dev \
        xz \
        xz-dev \
        zlib-dev \
    ; \
    wget -O /tmp/python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz"; \
    echo "$PYTHON_SHA256  /tmp/python.tar.xz" | sha256sum -c -; \
    wget -O /tmp/python.tar.xz.asc "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz.asc"; \
    export GNUPGHOME="$(mktemp -d)"; \
    gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$PYTHON_GPG_FINGERPRINT"; \
    actual_fingerprint="$(gpg --batch --with-colons --fingerprint "$PYTHON_GPG_FINGERPRINT" | awk -F: '$1 == "fpr" { print $10; exit }')"; \
    test "$actual_fingerprint" = "$PYTHON_GPG_FINGERPRINT"; \
    gpg --batch --verify /tmp/python.tar.xz.asc /tmp/python.tar.xz; \
    gpgconf --kill all; \
    rm -rf "$GNUPGHOME" /tmp/python.tar.xz.asc; \
    mkdir -p /usr/src/python; \
    tar --extract --directory /usr/src/python --strip-components=1 --file /tmp/python.tar.xz; \
    rm /tmp/python.tar.xz

WORKDIR /usr/src/python
COPY scripts/apply_expat_cve_patch.py /tmp/apply_expat_cve_patch.py
COPY scripts/verify_expat_duplicate_attlist.py /tmp/verify_expat_duplicate_attlist.py
COPY scripts/apply_expat_valueless_default_patch.py /tmp/apply_expat_valueless_default_patch.py
COPY scripts/verify_expat_valueless_default_attlist.py /tmp/verify_expat_valueless_default_attlist.py

RUN set -eux; \
    /usr/bin/python3 /tmp/apply_expat_cve_patch.py Modules/expat/xmlparse.c; \
    /usr/bin/python3 /tmp/apply_expat_valueless_default_patch.py Modules/expat/xmlparse.c; \
    patched_block="$(sed -n '/^defineAttribute(ELEMENT_TYPE/,/^}/p' Modules/expat/xmlparse.c)"; \
    printf '%s\n' "$patched_block" | grep -Fq 'NAMED *const nameFound'; \
    if printf '%s\n' "$patched_block" | grep -Fq 'if (value || isId)'; then echo 'Expat patch was not applied'; exit 1; fi; \
    ./configure \
        --enable-loadable-sqlite-extensions \
        --enable-option-checking=fatal \
        --enable-shared \
        --with-ensurepip; \
    nproc="$(nproc)"; \
    EXTRA_CFLAGS="-DTHREAD_STACK_SIZE=0x100000"; \
    LDFLAGS="${LDFLAGS:-} -Wl,--strip-all"; \
    arch="$(apk --print-arch)"; \
    case "$arch" in \
        x86_64|aarch64) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;; \
        *) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer" ;; \
    esac; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS"; \
    rm -f python; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS -Wl,-rpath='\$\$ORIGIN/../lib'" python; \
    make install; \
    /usr/local/bin/python3.13 --version; \
    /usr/local/bin/python3.13 /tmp/verify_expat_duplicate_attlist.py; \
    /usr/local/bin/python3.13 /tmp/verify_expat_valueless_default_attlist.py; \
    export PYTHONDONTWRITEBYTECODE=1; \
    find /usr/local -depth \
        \( \
            \( -type d -a \( -name test -o -name tests -o -name idle_test \) \) \
            -o \( -type f -a \( -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.a' \) \) \
        \) -exec rm -rf '{}' +; \
    find /usr/local -type f -executable -not \( -name '*tkinter*' \) \
        -exec scanelf --needed --nobanner --format '%n#p' '{}' ';' \
        | tr ',' '\n' \
        | sort -u \
        | awk 'system("[ -e /usr/local/lib/" $1 " ]") == 0 { next } { print "so:" $1 }' \
        | xargs -rt apk add --no-network --virtual .python-rundeps; \
    apk del --no-network .build-deps; \
    for package in python3 py3-pip py3-msgpack py3-setuptools py3-urllib3; do \
        if apk info -e "$package" >/dev/null 2>&1; then apk del --no-network "$package"; fi; \
    done; \
    if apk info -e python3 >/dev/null 2>&1; then echo "system Python remained after build-dependency cleanup"; exit 1; fi; \
    rm -rf /usr/src/python /tmp/apply_expat_cve_patch.py /tmp/verify_expat_duplicate_attlist.py /tmp/apply_expat_valueless_default_patch.py /tmp/verify_expat_valueless_default_attlist.py

RUN set -eux; \
    for src in idle3 pip3 pydoc3 python3 python3-config; do \
        dst="$(echo "$src" | tr -d 3)"; \
        [ -s "/usr/local/bin/$src" ]; \
        [ ! -e "/usr/local/bin/$dst" ]; \
        ln -svT "$src" "/usr/local/bin/$dst"; \
    done

WORKDIR /app
COPY requirements.txt ./
RUN set -eux; \
    python3.13 -m venv /opt/venv; \
    /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip; \
    /opt/venv/bin/python -m pip install --no-cache-dir --force-reinstall -r requirements.txt; \
    /opt/venv/bin/python -m pip check; \
    /opt/venv/bin/python -c "import cryptography, msgpack, psycopg, sqlalchemy; print('DEPENDENCY_VERSIONS', cryptography.__version__, msgpack.__version__, psycopg.__version__, sqlalchemy.__version__)"; \
    /opt/venv/bin/python -m pip uninstall -y pytest; \
    rm -rf /opt/venv/lib/python3.13/site-packages/pip \
           /opt/venv/lib/python3.13/site-packages/pip-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/setuptools \
           /opt/venv/lib/python3.13/site-packages/setuptools-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/wheel \
           /opt/venv/lib/python3.13/site-packages/wheel-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/pkg_resources; \
    rm -rf /usr/local/lib/python3.13/site-packages/pip \
           /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.13/site-packages/setuptools \
           /usr/local/lib/python3.13/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.13/site-packages/wheel \
           /usr/local/lib/python3.13/site-packages/wheel-*.dist-info \
           /usr/local/lib/python3.13/site-packages/pkg_resources \
           /usr/local/lib/python3.13/ensurepip; \
    rm -f /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.13 \
          /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13; \
    if [ -e /usr/local/lib/python3.13/ensurepip ] || [ -e /usr/local/lib/python3.13/site-packages/pip ]; then \
        echo "build-time pip/ensurepip artefacts remained in runtime image"; exit 1; \
    fi

ENV PATH=/opt/venv/bin:/usr/local/bin:$PATH

COPY app ./app
COPY scripts/apply_main_ruleset.py \
     scripts/check_codeql_sarif.py \
     scripts/migrate_postgres.py \
     scripts/wait_for_postgres_schema.py \
     scripts/project_continuity.py \
     scripts/run_paid_order_worker.py \
     scripts/staging_rehearsal.py \
     scripts/staging_verify.py \
     scripts/state_continuity_runtime.py \
     scripts/stress_runtime.py \
     scripts/verify_agent_runtime.py \
     scripts/verify_business_invoice.py \
     scripts/verify_decision_report.py \
     scripts/verify_nina_igor_gate.py \
     scripts/verify_nina_parallel_ollama.py \
     scripts/verify_provenance_runtime.py \
     scripts/verify_readme_claims.py \
     ./scripts/
COPY web ./web

RUN set -eux; \
    adduser -D -u 10001 -h /home/ola ola; \
    mkdir -p /data; \
    chown -R root:root /app; \
    chmod -R a-w /app; \
    chown -R ola:ola /data /home/ola

USER ola
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
