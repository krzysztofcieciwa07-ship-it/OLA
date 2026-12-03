FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS python-build

ENV PATH=/usr/local/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    apk update; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates tzdata

ENV PYTHON_VERSION=3.13.18 \
    PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68

RUN set -eux; \
    apk add --no-cache --virtual .build-deps \
        bzip2-dev dpkg-dev dpkg findutils g++ gcc gdbm-dev gnupg libc-dev \
        libffi-dev linux-headers make ncurses-dev openssl-dev pax-utils \
        readline-dev sqlite-dev tar xz xz-dev zlib-dev; \
    wget -O python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION}/Python-${PYTHON_VERSION}.tar.xz"; \
    echo "${PYTHON_SHA256} *python.tar.xz" | sha256sum -c -; \
    wget -O python.tar.xz.asc "https://www.python.org/ftp/python/${PYTHON_VERSION}/Python-${PYTHON_VERSION}.tar.xz.asc"; \
    GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
    gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$(printf '%s%s%s%s' '7169605F62' 'C751356D05' '4A26A821E6' '80E5FA6305')"; \
    gpg --batch --verify python.tar.xz.asc python.tar.xz; \
    gpgconf --kill all; \
    rm -rf "$GNUPGHOME" python.tar.xz.asc; \
    mkdir -p /usr/src/python; \
    tar --extract --directory /usr/src/python --strip-components=1 --file python.tar.xz; \
    rm python.tar.xz

COPY scripts/apply_cpython_expat_cve_2026_137992.sh /tmp/apply_cpython_expat_cve_2026_137992.sh
COPY scripts/verify_expat_cve_2026_137992.py /tmp/verify_expat_cve_2026_137992.py

RUN set -eux; \
    cd /usr/src/python; \
    sh /tmp/apply_cpython_expat_cve_2026_137992.sh Modules/expat/xmlparse.c; \
    grep -Fq 'NAMED *const nameFound' Modules/expat/xmlparse.c; \
    gnuArch="$(dpkg-architecture --query DEB_BUILD_GNU_TYPE)"; \
    ./configure --build="$gnuArch" --enable-loadable-sqlite-extensions \
        --enable-option-checking=fatal --enable-shared \
        $(test "${gnuArch%%-*}" != 'riscv64' && echo '--with-lto') --with-ensurepip; \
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
    python3.13 --version; \
    python3.13 /tmp/verify_expat_cve_2026_137992.py; \
    cd /; \
    rm -rf /usr/src/python /tmp/apply_cpython_expat_cve_2026_137992.sh /tmp/verify_expat_cve_2026_137992.py; \
    find /usr/local -depth \( \( -type d -a \( -name test -o -name tests -o -name idle_test \) \) \
        -o \( -type f -a \( -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.a' \) \) \) -exec rm -rf '{}' +; \
    find /usr/local -type f -executable -not \( -name '*tkinter*' \) \
        -exec scanelf --needed --nobanner --format '%n#p' '{}' ';' \
        | tr ',' '\n' | sort -u \
        | awk 'system("[ -e /usr/local/lib/" $1 " ]") == 0 { next } { print "so:" $1 }' \
        > /tmp/python-runtime-libs.txt; \
    test -s /tmp/python-runtime-libs.txt; \
    apk del --no-network .build-deps

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

ENV PATH=/usr/local/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OLA_EG_DB_PATH=/data/ola.db

RUN set -eux; \
    apk update; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates tzdata

COPY --from=python-build /usr/local /usr/local
COPY --from=python-build /tmp/python-runtime-libs.txt /tmp/python-runtime-libs.txt

RUN set -eux; \
    set -- $(cat /tmp/python-runtime-libs.txt); \
    if [ "$#" -gt 0 ]; then apk add --no-cache "$@"; fi; \
    rm -f /tmp/python-runtime-libs.txt; \
    python3.13 --version

WORKDIR /app

ARG OLA_SOURCE_COMMIT=UNKNOWN
LABEL org.opencontainers.image.revision=${OLA_SOURCE_COMMIT}
RUN OLA_SOURCE_COMMIT="$OLA_SOURCE_COMMIT" python3.13 -c 'import json,os,pathlib; pathlib.Path("/app/ola-build-info.json").write_text(json.dumps({"schema":"ola-build-info/v1","source_commit":os.environ["OLA_SOURCE_COMMIT"]},sort_keys=True),encoding="utf-8")'
ENV OLA_BUILD_INFO_PATH=/app/ola-build-info.json

COPY requirements.txt ./
RUN python3.13 -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/python -m pip install --no-cache-dir --force-reinstall -r requirements.txt \
    && /opt/venv/bin/python -m pip check \
    && /opt/venv/bin/python -c "import cryptography, msgpack, psycopg, setuptools, urllib3, wheel; print('DEPENDENCY_VERSIONS', cryptography.__version__, msgpack.__version__, psycopg.__version__, setuptools.__version__, urllib3.__version__, wheel.__version__)" \
    && /opt/venv/bin/python -m pip uninstall -y pytest \
    && rm -rf /opt/venv/lib/python3.13/site-packages/pip \
              /opt/venv/lib/python3.13/site-packages/pip-*.dist-info \
              /opt/venv/lib/python3.13/site-packages/setuptools \
              /opt/venv/lib/python3.13/site-packages/setuptools-*.dist-info \
              /opt/venv/lib/python3.13/site-packages/wheel \
              /opt/venv/lib/python3.13/site-packages/wheel-*.dist-info \
              /opt/venv/lib/python3.13/site-packages/pkg_resources \
    && rm -f /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.13
ENV PATH=/opt/venv/bin:$PATH

COPY app ./app
COPY scripts ./scripts
COPY web ./web

RUN adduser -D -H -u 10001 ola \
    && mkdir -p /data \
    && chown -R root:root /app \
    && chmod -R a-w /app \
    && chown -R ola:ola /data

USER ola
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
