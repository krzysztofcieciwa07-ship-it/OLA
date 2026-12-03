FROM alpine:3.24

ENV PATH=/usr/local/bin:$PATH \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OLA_EG_DB_PATH=/data/ola.db

ARG PYTHON_VERSION=3.13.18
ARG PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68
ARG OLA_SOURCE_COMMIT=UNKNOWN

LABEL org.opencontainers.image.revision=${OLA_SOURCE_COMMIT} \
      org.opencontainers.image.base.name="alpine:3.24" \
      org.opencontainers.image.description="OLA runtime with patched bundled Expat for CVE-2026-137992"

WORKDIR /app

COPY docker/patches/cpython-3.13.18-expat-cve-2026-137992.patch /tmp/cpython-expat-fix.patch
COPY docker/verify_expat_attlist_fix.py /tmp/verify_expat_attlist_fix.py

# Build CPython from the official source tarball. The bundled Expat source is
# patched before compilation; no system expat package is linked into CPython.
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
        patch \
        pax-utils \
        readline-dev \
        sqlite-dev \
        tar \
        tcl-dev \
        tk \
        tk-dev \
        util-linux-dev \
        xz \
        xz-dev \
        zlib-dev; \
    wget -O /tmp/python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz"; \
    echo "$PYTHON_SHA256  /tmp/python.tar.xz" | sha256sum -c -; \
    wget -O /tmp/python.tar.xz.asc "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz.asc"; \
    GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
    gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys 7169605F62C751356D054A26A821E680E5FA6305; \
    gpg --batch --verify /tmp/python.tar.xz.asc /tmp/python.tar.xz; \
    gpgconf --kill all; \
    rm -rf "$GNUPGHOME" /tmp/python.tar.xz.asc; \
    mkdir -p /usr/src/python; \
    tar --extract --directory /usr/src/python --strip-components=1 --file /tmp/python.tar.xz; \
    rm /tmp/python.tar.xz; \
    cd /usr/src/python; \
    patch --fuzz=0 -p1 < /tmp/cpython-expat-fix.patch; \
    if grep -Fq 'if (value || isId)' Modules/expat/xmlparse.c; then \
        echo "Bundled Expat still contains the vulnerable conditional"; exit 1; \
    fi; \
    gnuArch="$(dpkg-architecture --query DEB_BUILD_GNU_TYPE)"; \
    ./configure \
        --build="$gnuArch" \
        --enable-loadable-sqlite-extensions \
        --enable-option-checking=fatal \
        --enable-shared \
        $(test "${gnuArch%%-*}" != 'riscv64' && echo '--with-lto') \
        --with-ensurepip; \
    nproc="$(nproc)"; \
    EXTRA_CFLAGS="-DTHREAD_STACK_SIZE=0x100000"; \
    LDFLAGS="${LDFLAGS:-} -Wl,--strip-all"; \
    arch="$(apk --print-arch)"; \
    case "$arch" in \
        x86_64|aarch64) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;; \
        x86) ;; \
        *) EXTRA_CFLAGS="$EXTRA_CFLAGS -fno-omit-frame-pointer" ;; \
    esac; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS"; \
    rm -f python; \
    make -j "$nproc" "EXTRA_CFLAGS=$EXTRA_CFLAGS" "LDFLAGS=$LDFLAGS -Wl,-rpath='\$\$ORIGIN/../lib'" python; \
    make install; \
    cd /; \
    rm -rf /usr/src/python; \
    python3 /tmp/verify_expat_attlist_fix.py; \
    find /usr/local -depth \
        \( \
            \( -type d -a \( -name test -o -name tests -o -name idle_test \) \) \
            -o \( -type f -a \( -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.a' \) \) \
        \) -exec rm -rf '{}' +; \
    find /usr/local -type f -executable -not \( -name '*tkinter*' \) -exec scanelf --needed --nobanner --format '%n#p' '{}' ';' \
        | tr ',' '\n' \
        | sort -u \
        | awk 'system("[ -e /usr/local/lib/" $1 " ]") == 0 { next } { print "so:" $1 }' \
        | xargs -rt apk add --no-network --virtual .python-rundeps; \
    apk del --no-network .build-deps; \
    rm -f /tmp/cpython-expat-fix.patch /tmp/verify_expat_attlist_fix.py; \
    python3 --version; \
    python3 -c 'import pyexpat; print("BUNDLED_EXPAT_VERSION=" + pyexpat.EXPAT_VERSION)'

RUN set -eux; \
    for src in idle3 pip3 pydoc3 python3 python3-config; do \
        dst="$(echo "$src" | tr -d 3)"; \
        [ -s "/usr/local/bin/$src" ]; \
        [ ! -e "/usr/local/bin/$dst" ]; \
        ln -svT "$src" "/usr/local/bin/$dst"; \
    done

ENV PATH=/opt/venv/bin:/usr/local/bin:$PATH \
    OLA_BUILD_INFO_PATH=/app/ola-build-info.json

COPY requirements.txt ./
RUN set -eux; \
    python3 -m venv /opt/venv; \
    python -m pip install --no-cache-dir --upgrade pip; \
    python -m pip install --no-cache-dir --force-reinstall -r requirements.txt; \
    python -m pip check; \
    python -c "import cryptography, msgpack, psycopg, setuptools, urllib3, wheel; print('DEPENDENCY_VERSIONS', cryptography.__version__, msgpack.__version__, psycopg.__version__, setuptools.__version__, urllib3.__version__, wheel.__version__)"; \
    python -m pip uninstall -y pytest; \
    rm -rf /opt/venv/lib/python3.13/site-packages/pip \
           /opt/venv/lib/python3.13/site-packages/pip-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/setuptools \
           /opt/venv/lib/python3.13/site-packages/setuptools-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/wheel \
           /opt/venv/lib/python3.13/site-packages/wheel-*.dist-info \
           /opt/venv/lib/python3.13/site-packages/pkg_resources; \
    rm -f /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.13

RUN OLA_SOURCE_COMMIT="$OLA_SOURCE_COMMIT" python -c 'import json,os,pathlib; pathlib.Path("/app/ola-build-info.json").write_text(json.dumps({"schema":"ola-build-info/v1","source_commit":os.environ["OLA_SOURCE_COMMIT"]},sort_keys=True),encoding="utf-8")'

COPY app ./app
COPY scripts ./scripts
COPY web ./web

RUN addgroup -S ola \
    && adduser -S -D -H -u 10001 -G ola ola \
    && mkdir -p /data \
    && chown -R root:root /app \
    && chmod -R a-w /app \
    && chown -R ola:ola /data

USER ola
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
