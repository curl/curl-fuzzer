cmake_minimum_required(VERSION 3.24)
project(curl_fuzzer_deps)

# OSS-Fuzz builders expose enough CPUs for Ninja to start dozens of linker
# processes concurrently, but coverage instrumentation makes each link much
# more memory-hungry. Keep compilation fully parallel while bounding the peak
# memory used by links. Job pools are a Ninja feature, so other generators
# retain their existing scheduling.
if(CMAKE_GENERATOR MATCHES "Ninja")
    set_property(GLOBAL APPEND PROPERTY JOB_POOLS curl_fuzzer_link_pool=8)
    set(CMAKE_JOB_POOL_LINK curl_fuzzer_link_pool)
endif()

if(NOT "$ENV{MAKE}" STREQUAL "")
    set(MAKE "$ENV{MAKE}")
else()
    set(MAKE "make")
endif()

include(ExternalProject)

# Dependency prefixes are cached between CI runs. This marker both records the
# library/header-only install policy and provides a single version to bump when
# that policy changes, forcing restored prefixes through a clean restage.
set(MINIMAL_INSTALL_RECIPE minimal-install-v1)
set(MINIMAL_INSTALL_STAMP_NAME .curl-fuzzer-${MINIMAL_INSTALL_RECIPE})

# LLVM source-based coverage, driven by codecoverage.sh. When ON, libcurl and
# the fuzzer binaries are compiled with -fprofile-instr-generate,
# -fcoverage-mapping, and atomic profile counter updates; third-party deps
# (openssl, zlib, zstd, brotli, nghttp2, libidn2, openldap,
# libprotobuf-mutator + its bundled protobuf/abseil) are left uninstrumented.
# Only curl is what we want covered, and leaving deps alone keeps the link size
# of the curl_fuzzer_proto binaries under the memory limits of a stock GitHub
# runner.
option(ENABLE_COVERAGE "Instrument libcurl + fuzzer binaries for LLVM coverage" OFF)
option(ENABLE_OPENSSL_CONTRACT_SHIM
    "Assert if OpenSSL I/O continues after a fatal result" ON)
option(ENABLE_ZSTD_CONTRACT_SHIM
    "Assert if zstd decompression continues after an error" ON)
option(ENABLE_NGHTTP2_CONTRACT_SHIM
    "Assert if a poisoned nghttp2 session is used by a fuzz executable" ON)
option(ENABLE_NGTCP2_CONTRACT_SHIM
    "Assert ngtcp2 packet-coalescing contract violations" ON)
set(COVERAGE_COMPILE_FLAGS "")
set(COVERAGE_LINK_FLAGS "")
if(ENABLE_COVERAGE)
    set(COVERAGE_COMPILE_FLAGS
        -fprofile-instr-generate
        -fcoverage-mapping
        -fprofile-update=atomic)
    set(COVERAGE_LINK_FLAGS -fprofile-instr-generate)
    message(STATUS "Coverage instrumentation: ENABLED for libcurl and fuzzers")
endif()

# Keep local coverage, OSS-Fuzz coverage, and Fuzz Introspector on one source
# surface. This predicate is also used for deterministic observation probes
# below, so an analysis report never describes code built with a different
# set of analysis-only features.
set(CURL_FUZZER_ANALYSIS_BUILD OFF)
if(ENABLE_COVERAGE OR "$ENV{SANITIZER}" STREQUAL "coverage" OR
   "$ENV{SANITIZER}" STREQUAL "introspector")
    set(CURL_FUZZER_ANALYSIS_BUILD ON)
endif()

# Install zlib
#
# renovate: datasource=github-tags depName=madler/zlib
set(ZLIB_VERSION 1.4)
set(ZLIB_URL https://github.com/madler/zlib/releases/download/v${ZLIB_VERSION}/zlib-${ZLIB_VERSION}.tar.xz
             https://zlib.net/zlib-${ZLIB_VERSION}.tar.xz)
set(ZLIB_BUILD_NAME zlib-${ZLIB_VERSION})
set(ZLIB_INSTALL_DIR ${CMAKE_BINARY_DIR}/${ZLIB_BUILD_NAME}-install)
set(ZLIB_STATIC_LIB ${ZLIB_INSTALL_DIR}/lib/libz.a)
set(ZLIB_INSTALL_STAMP ${ZLIB_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${ZLIB_INSTALL_STAMP} OR NOT EXISTS ${ZLIB_STATIC_LIB})
    ExternalProject_Add(zlib_external
        URL ${ZLIB_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${ZLIB_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        CONFIGURE_COMMAND ./configure --static --prefix=${ZLIB_INSTALL_DIR}
        BUILD_COMMAND ${MAKE} libz.a
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${ZLIB_INSTALL_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${ZLIB_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E make_directory ${ZLIB_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/zlib.h <SOURCE_DIR>/zconf.h
            ${ZLIB_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/libz.a ${ZLIB_STATIC_LIB}
        COMMAND ${CMAKE_COMMAND} -E touch ${ZLIB_INSTALL_STAMP}
        BUILD_IN_SOURCE 1
        BUILD_BYPRODUCTS ${ZLIB_STATIC_LIB} ${ZLIB_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
else()
    message(STATUS "zlib already installed at ${ZLIB_INSTALL_DIR}, skipping build")
    add_custom_target(zlib_external)
endif()

# Install zstd
#
# renovate: datasource=github-tags depName=facebook/zstd
set(ZSTD_VERSION 1.6.0)
set(ZSTD_URL https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/zstd-${ZSTD_VERSION}.tar.gz)
set(ZSTD_BUILD_NAME zstd-${ZSTD_VERSION})
set(ZSTD_INSTALL_DIR ${CMAKE_BINARY_DIR}/${ZSTD_BUILD_NAME}-install)
set(ZSTD_STATIC_LIB ${ZSTD_INSTALL_DIR}/lib/libzstd.a)
set(ZSTD_INSTALL_STAMP ${ZSTD_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${ZSTD_INSTALL_STAMP} OR NOT EXISTS ${ZSTD_STATIC_LIB})
    ExternalProject_Add(zstd_external
        URL ${ZSTD_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${ZSTD_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        SOURCE_SUBDIR build/cmake
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${ZSTD_INSTALL_DIR}
            -DCMAKE_INSTALL_LIBDIR=lib
            -DZSTD_BUILD_SHARED=OFF
            -DZSTD_BUILD_STATIC=ON
            -DZSTD_BUILD_COMPRESSION=OFF
            -DZSTD_BUILD_DECOMPRESSION=ON
            -DZSTD_BUILD_DICTBUILDER=OFF
            -DZSTD_LEGACY_SUPPORT=OFF
            -DZSTD_MULTITHREAD_SUPPORT=OFF
            -DZSTD_BUILD_PROGRAMS=OFF
            -DZSTD_BUILD_CONTRIB=OFF
            -DZSTD_BUILD_TESTS=OFF
        BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR>
            --target libzstd_static
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${ZSTD_INSTALL_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${ZSTD_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E make_directory ${ZSTD_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/lib/zstd.h <SOURCE_DIR>/lib/zstd_errors.h
            ${ZSTD_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <BINARY_DIR>/lib/libzstd.a ${ZSTD_STATIC_LIB}
        COMMAND ${CMAKE_COMMAND} -E touch ${ZSTD_INSTALL_STAMP}
        BUILD_BYPRODUCTS ${ZSTD_STATIC_LIB} ${ZSTD_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
else()
    message(STATUS "zstd already installed at ${ZSTD_INSTALL_DIR}, skipping build")
    add_custom_target(zstd_external)
endif()

# Install Brotli
#
# renovate: datasource=github-tags depName=google/brotli
set(BROTLI_VERSION 1.2.1)
set(BROTLI_URL https://github.com/google/brotli/archive/refs/tags/v${BROTLI_VERSION}.tar.gz)
set(BROTLI_BUILD_NAME brotli-${BROTLI_VERSION})
set(BROTLI_INSTALL_DIR ${CMAKE_BINARY_DIR}/${BROTLI_BUILD_NAME}-install)
set(BROTLI_DEC_STATIC_LIB ${BROTLI_INSTALL_DIR}/lib/libbrotlidec.a)
set(BROTLI_COMMON_STATIC_LIB ${BROTLI_INSTALL_DIR}/lib/libbrotlicommon.a)
set(BROTLI_STATIC_LIBS ${BROTLI_DEC_STATIC_LIB} ${BROTLI_COMMON_STATIC_LIB})
set(BROTLI_INSTALL_STAMP ${BROTLI_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${BROTLI_INSTALL_STAMP} OR
   NOT EXISTS ${BROTLI_DEC_STATIC_LIB} OR
   NOT EXISTS ${BROTLI_COMMON_STATIC_LIB})
    ExternalProject_Add(brotli_external
        URL ${BROTLI_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${BROTLI_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${BROTLI_INSTALL_DIR}
            -DCMAKE_INSTALL_LIBDIR=lib
            -DBUILD_SHARED_LIBS=OFF
            -DBROTLI_BUILD_TOOLS=OFF
            -DBROTLI_DISABLE_TESTS=ON
        BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR>
            --target brotlidec
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${BROTLI_INSTALL_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory
            ${BROTLI_INSTALL_DIR}/include/brotli
        COMMAND ${CMAKE_COMMAND} -E make_directory ${BROTLI_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/c/include/brotli/decode.h
            <SOURCE_DIR>/c/include/brotli/port.h
            <SOURCE_DIR>/c/include/brotli/shared_dictionary.h
            <SOURCE_DIR>/c/include/brotli/types.h
            ${BROTLI_INSTALL_DIR}/include/brotli
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <BINARY_DIR>/libbrotlicommon.a
            <BINARY_DIR>/libbrotlidec.a
            ${BROTLI_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E touch ${BROTLI_INSTALL_STAMP}
        BUILD_BYPRODUCTS ${BROTLI_STATIC_LIBS} ${BROTLI_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
else()
    message(STATUS "Brotli already installed at ${BROTLI_INSTALL_DIR}, skipping build")
    add_custom_target(brotli_external)
endif()

# For the memory sanitizer build, turn off OpenSSL as it causes bugs we can't
# affect (see 16697, 17624)
if(NOT "$ENV{SANITIZER}" STREQUAL "memory")
    message(STATUS "Building OpenSSL as a dependency")
    # Install openssl
    #
    # renovate: datasource=github-tags depName=openssl/openssl
    set(OPENSSL_VERSION 4.1.1)
    set(OPENSSL_URL
        https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz)
    set(OPENSSL_BUILD_NAME openssl-${OPENSSL_VERSION})
    set(OPENSSL_INSTALL_DIR ${CMAKE_BINARY_DIR}/${OPENSSL_BUILD_NAME}-install)
    set(OPENSSL_STATIC_LIB ${OPENSSL_INSTALL_DIR}/lib/libssl.a ${OPENSSL_INSTALL_DIR}/lib/libcrypto.a)
    set(OPENSSL_INSTALL_STAMP ${OPENSSL_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

    # Architecture and sanitizer logic
    set(OPENSSL_ARCH_TARGET "")
    set(OPENSSL_ARCH_FLAG "")
    set(OPENSSL_EC_FLAG "enable-ec_nistp_64_gcc_128")
    if("$ENV{ARCHITECTURE}" STREQUAL "i386")
        set(OPENSSL_ARCH_TARGET "linux-generic32")
        set(OPENSSL_ARCH_FLAG "386")
        set(OPENSSL_EC_FLAG "no-threads")
    endif()

    set(OPENSSL_ASM_FLAG "")
    if("$ENV{SANITIZER}" STREQUAL "memory")
        set(OPENSSL_ASM_FLAG "no-asm")
    endif()

    # Compose the config command
    set(OPENSSL_CONFIGURE_COMMAND
        ./Configure
        ${OPENSSL_ARCH_TARGET}
        --prefix=${OPENSSL_INSTALL_DIR}
        --libdir=lib
        --debug
        -DPEDANTIC
        -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
        no-shared
        no-tests
        no-apps
        no-makedepend
        no-engine
        ${OPENSSL_ASM_FLAG}
        ${OPENSSL_ARCH_FLAG}
        enable-tls1_3
        enable-rc5
        enable-md2
        ${OPENSSL_EC_FLAG}
        enable-nextprotoneg
        enable-weak-ssl-ciphers
        --with-zlib-include=${ZLIB_INSTALL_DIR}/include
        --with-zlib-lib=${ZLIB_INSTALL_DIR}/lib
        $ENV{OPENSSLFLAGS}
    )

    if(NOT EXISTS ${OPENSSL_INSTALL_STAMP} OR
       NOT EXISTS ${OPENSSL_INSTALL_DIR}/lib/libssl.a OR
       NOT EXISTS ${OPENSSL_INSTALL_DIR}/lib/libcrypto.a)
        ExternalProject_Add(openssl_external
            URL ${OPENSSL_URL}
            PREFIX ${CMAKE_BINARY_DIR}/${OPENSSL_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
            CONFIGURE_COMMAND ${OPENSSL_CONFIGURE_COMMAND}
            BUILD_COMMAND ${MAKE} build_libs
            INSTALL_COMMAND
                ${CMAKE_COMMAND} -E remove_directory ${OPENSSL_INSTALL_DIR}
            COMMAND ${MAKE} install_dev
            COMMAND ${CMAKE_COMMAND} -E remove_directory
                ${OPENSSL_INSTALL_DIR}/lib/cmake
            COMMAND ${CMAKE_COMMAND} -E remove_directory
                ${OPENSSL_INSTALL_DIR}/lib/pkgconfig
            COMMAND ${CMAKE_COMMAND} -E touch ${OPENSSL_INSTALL_STAMP}
            BUILD_IN_SOURCE 1
            BUILD_BYPRODUCTS ${OPENSSL_STATIC_LIB} ${OPENSSL_INSTALL_STAMP}
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            DOWNLOAD_NO_PROGRESS 1
        )
        add_dependencies(openssl_external zlib_external)
    else()
        message(STATUS "OpenSSL already installed at ${OPENSSL_INSTALL_DIR}, skipping build")
        add_custom_target(openssl_external)
    endif()

    # Set the OpenSSL option for nghttp2
    set(NGHTTP2_OPENSSL_OPTION -DOPENSSL_ROOT_DIR=${OPENSSL_INSTALL_DIR})

    # Set the dependency option for openssl
    set(OPENSSL_DEP openssl_external)
else()
    message(STATUS "Not building OpenSSL")
    set(NGHTTP2_OPENSSL_OPTION -DOPENSSL_INCLUDE_DIR=)
    set(OPENSSL_DEP "")
    set(OPENSSL_STATIC_LIB "")
endif()

# Install nghttp2
#
# renovate: datasource=github-tags depName=nghttp2/nghttp2
set(NGHTTP2_VERSION 1.72.0)
set(NGHTTP2_URL https://github.com/nghttp2/nghttp2/releases/download/v${NGHTTP2_VERSION}/nghttp2-${NGHTTP2_VERSION}.tar.xz)
set(NGHTTP2_BUILD_NAME nghttp2-${NGHTTP2_VERSION})
set(NGHTTP2_INSTALL_DIR ${CMAKE_BINARY_DIR}/${NGHTTP2_BUILD_NAME}-install)
set(NGHTTP2_STATIC_LIB ${NGHTTP2_INSTALL_DIR}/lib/libnghttp2.a)
set(NGHTTP2_INSTALL_STAMP ${NGHTTP2_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${NGHTTP2_INSTALL_STAMP} OR NOT EXISTS ${NGHTTP2_STATIC_LIB})
    ExternalProject_Add(nghttp2_external
        URL ${NGHTTP2_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${NGHTTP2_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${NGHTTP2_INSTALL_DIR} -DCMAKE_INSTALL_LIBDIR=lib
            -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF
            -DENABLE_LIB_ONLY=ON -DENABLE_THREADS=OFF -DBUILD_TESTING=OFF -DENABLE_DOC=OFF ${NGHTTP2_OPENSSL_OPTION}
        BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR>
            --target nghttp2_static
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${NGHTTP2_INSTALL_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory
            ${NGHTTP2_INSTALL_DIR}/include/nghttp2
        COMMAND ${CMAKE_COMMAND} -E make_directory ${NGHTTP2_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/lib/includes/nghttp2/nghttp2.h
            <BINARY_DIR>/lib/includes/nghttp2/nghttp2ver.h
            ${NGHTTP2_INSTALL_DIR}/include/nghttp2
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <BINARY_DIR>/lib/libnghttp2.a ${NGHTTP2_STATIC_LIB}
        COMMAND ${CMAKE_COMMAND} -E touch ${NGHTTP2_INSTALL_STAMP}
        BUILD_BYPRODUCTS ${NGHTTP2_STATIC_LIB} ${NGHTTP2_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
    add_dependencies(nghttp2_external ${OPENSSL_DEP} zlib_external)
else()
    message(STATUS "nghttp2 already installed at ${NGHTTP2_INSTALL_DIR}, skipping build")
    add_custom_target(nghttp2_external)
endif()

# Install libidn2
#
# renovate: datasource=github-tags depName=libidn/libidn2
set(LIBIDN2_VERSION 2.3.8)
set(LIBIDN2_URL https://mirrors.kernel.org/gnu/libidn/libidn2-${LIBIDN2_VERSION}.tar.gz
                https://ftpmirror.gnu.org/libidn/libidn2-${LIBIDN2_VERSION}.tar.gz
                https://ftp.gnu.org/gnu/libidn/libidn2-${LIBIDN2_VERSION}.tar.gz)
set(LIBIDN2_BUILD_NAME libidn2-${LIBIDN2_VERSION})
set(LIBIDN2_INSTALL_DIR ${CMAKE_BINARY_DIR}/${LIBIDN2_BUILD_NAME}-install)
set(LIBIDN2_STATIC_LIB ${LIBIDN2_INSTALL_DIR}/lib/libidn2.a)
set(LIBIDN2_INSTALL_STAMP ${LIBIDN2_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${LIBIDN2_INSTALL_STAMP} OR NOT EXISTS ${LIBIDN2_STATIC_LIB})
    ExternalProject_Add(libidn2_external
        URL ${LIBIDN2_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${LIBIDN2_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        CONFIGURE_COMMAND ./configure --disable-dependency-tracking --prefix=${LIBIDN2_INSTALL_DIR} --disable-shared --enable-static
            --disable-doc --disable-nls
        BUILD_COMMAND ${MAKE} -C <SOURCE_DIR>/gl all
        COMMAND ${MAKE} -C <SOURCE_DIR>/unistring all
        COMMAND ${MAKE} -C <SOURCE_DIR>/lib all
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${LIBIDN2_INSTALL_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${LIBIDN2_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E make_directory ${LIBIDN2_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/lib/idn2.h ${LIBIDN2_INSTALL_DIR}/include
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/lib/.libs/libidn2.a ${LIBIDN2_STATIC_LIB}
        COMMAND ${CMAKE_COMMAND} -E touch ${LIBIDN2_INSTALL_STAMP}
        BUILD_IN_SOURCE 1
        BUILD_BYPRODUCTS ${LIBIDN2_STATIC_LIB} ${LIBIDN2_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
else()
    message(STATUS "libidn2 already installed at ${LIBIDN2_INSTALL_DIR}, skipping build")
    add_custom_target(libidn2_external)
endif()

# Install GDB if GDBMODE is set
set(GDB_VERSION 13.2)
set(GDB_URL https://mirrors.kernel.org/gnu/gdb/gdb-${GDB_VERSION}.tar.gz
            https://ftpmirror.gnu.org/gdb/gdb-${GDB_VERSION}.tar.gz
            https://ftp.gnu.org/gnu/gdb/gdb-${GDB_VERSION}.tar.gz)
set(GDB_BUILD_NAME gdb-${GDB_VERSION})
set(GDB_INSTALL_DIR ${CMAKE_BINARY_DIR}/${GDB_BUILD_NAME}-install)

option(BUILD_GDB "Build GDB as an external project" OFF)
if(BUILD_GDB)
    # GDB is a host tool, not a fuzz target — build with system GCC and
    # clean flags so sanitizer/fuzzer flags don't break its build.
    ExternalProject_Add(gdb_external
        URL ${GDB_URL}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        PREFIX ${CMAKE_BINARY_DIR}/${GDB_BUILD_NAME}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E env
            "CC=gcc" "CXX=g++"
            "CFLAGS=-O2" "CXXFLAGS=-O2" "LDFLAGS=" "CPPFLAGS="
            ./configure --disable-dependency-tracking --prefix=${GDB_INSTALL_DIR}
        BUILD_IN_SOURCE 1
    )
    set(GDB_DEP gdb_external)
else()
    set(GDB_DEP "")
endif()

# Install OpenLDAP
set(OPENLDAP_VERSION 2.7.2)
set(OPENLDAP_URL https://www.openldap.org/software/download/OpenLDAP/openldap-release/openldap-${OPENLDAP_VERSION}.tgz
                 https://mirror.lyrahosting.com/OpenLDAP/openldap-release/openldap-${OPENLDAP_VERSION}.tgz)
set(OPENLDAP_BUILD_NAME openldap-${OPENLDAP_VERSION})
set(OPENLDAP_INSTALL_DIR ${CMAKE_BINARY_DIR}/${OPENLDAP_BUILD_NAME}-install)
set(OPENLDAP_STATIC_LIB_LDAP ${OPENLDAP_INSTALL_DIR}/lib/libldap.a)
set(OPENLDAP_STATIC_LIB_LBER ${OPENLDAP_INSTALL_DIR}/lib/liblber.a)
set(OPENLDAP_INSTALL_STAMP ${OPENLDAP_INSTALL_DIR}/${MINIMAL_INSTALL_STAMP_NAME})

if(NOT EXISTS ${OPENLDAP_INSTALL_STAMP} OR
   NOT EXISTS ${OPENLDAP_STATIC_LIB_LDAP} OR
   NOT EXISTS ${OPENLDAP_STATIC_LIB_LBER})
    ExternalProject_Add(openldap_external
        URL ${OPENLDAP_URL}
        PREFIX ${CMAKE_BINARY_DIR}/${OPENLDAP_BUILD_NAME}-${MINIMAL_INSTALL_RECIPE}
        CONFIGURE_COMMAND ./configure --prefix=${OPENLDAP_INSTALL_DIR} --disable-shared --enable-static --without-tls --disable-slapd
        BUILD_COMMAND ${MAKE} -C <SOURCE_DIR>/include all
        COMMAND ${MAKE} -C <SOURCE_DIR>/libraries/liblber liblber.la
        COMMAND ${MAKE} -C <SOURCE_DIR>/libraries/libldap libldap.la
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${OPENLDAP_INSTALL_DIR}
        COMMAND ${MAKE} -C <SOURCE_DIR>/include install
        COMMAND ${CMAKE_COMMAND} -E make_directory ${OPENLDAP_INSTALL_DIR}/lib
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/libraries/liblber/.libs/liblber.a
            ${OPENLDAP_STATIC_LIB_LBER}
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/libraries/libldap/.libs/libldap.a
            ${OPENLDAP_STATIC_LIB_LDAP}
        COMMAND ${CMAKE_COMMAND} -E touch ${OPENLDAP_INSTALL_STAMP}
        BUILD_IN_SOURCE 1
        BUILD_BYPRODUCTS
            ${OPENLDAP_STATIC_LIB_LDAP}
            ${OPENLDAP_STATIC_LIB_LBER}
            ${OPENLDAP_INSTALL_STAMP}
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        DOWNLOAD_NO_PROGRESS 1
    )
else()
    message(STATUS "OpenLDAP already installed at ${OPENLDAP_INSTALL_DIR}, skipping build")
    add_custom_target(openldap_external)
endif()

# Additional TLS and HTTP/3 variants are useful only for the 64-bit structured
# suite. Keep them out of MSan until their complete crypto dependency stacks
# can be built against an instrumented C library; this mirrors the existing
# OpenSSL exclusion.
set(BUILD_GNUTLS_VARIANT FALSE)
set(GNUTLS_EXTERNAL_DEP "")
set(GNUTLS_CACHE_INSTALL_DIRS "")
set(BUILD_MBEDTLS_VARIANT FALSE)
set(MBEDTLS_EXTERNAL_DEP "")
set(MBEDTLS_CACHE_INSTALL_DIRS "")
set(BUILD_HTTP3_VARIANT FALSE)
set(HTTP3_EXTERNAL_DEP "")
set(HTTP3_CACHE_INSTALL_DIRS "")
if(NOT "$ENV{ARCHITECTURE}" STREQUAL "i386" AND
   NOT "$ENV{SANITIZER}" STREQUAL "memory")
    set(BUILD_GNUTLS_VARIANT TRUE)
    include(${CMAKE_SOURCE_DIR}/cmake/GnuTLSDependencies.cmake)
    set(BUILD_MBEDTLS_VARIANT TRUE)
    include(${CMAKE_SOURCE_DIR}/cmake/MbedTLSDependencies.cmake)
    set(BUILD_HTTP3_VARIANT TRUE)
    include(${CMAKE_SOURCE_DIR}/cmake/Http3Dependencies.cmake)
endif()

# Group non-curl dependencies into a single target
add_custom_target(deps
    DEPENDS
        zlib_external
        ${OPENSSL_DEP}
        nghttp2_external
        zstd_external
        brotli_external
        libidn2_external
        openldap_external
        ${GNUTLS_EXTERNAL_DEP}
        ${MBEDTLS_EXTERNAL_DEP}
        ${HTTP3_EXTERNAL_DEP}
)

# Now for the main dependencies!
#
# Compile and install curl. The existing target remains the default/OpenSSL
# build so cached artefacts and every established fuzzer retain their names.
# The backend variants consume the same source checkout from separate build
# and install trees.
set(CURL_INSTALL_DIR ${CMAKE_BINARY_DIR}/curl-install)
set(CURL_GNUTLS_INSTALL_DIR ${CMAKE_BINARY_DIR}/curl-gnutls-install)
set(CURL_MBEDTLS_INSTALL_DIR ${CMAKE_BINARY_DIR}/curl-mbedtls-install)
set(CURL_HTTP3_INSTALL_DIR ${CMAKE_BINARY_DIR}/curl-http3-install)

set(CURL_COMMON_CMAKE_ARGS
    -DCMAKE_INSTALL_LIBDIR=lib
    -DCURL_DISABLE_INSTALL=ON
    -DBUILD_SHARED_LIBS=OFF
    # curl's tests and examples are not part of any packaged fuzz target. In
    # addition to saving build time, disabling them keeps the build inputs in
    # line with the libcurl surface described by the Introspector report.
    -DBUILD_TESTING=OFF
    -DBUILD_EXAMPLES=OFF
    -DENABLE_DEBUG=ON
    -DCURL_HIDDEN_SYMBOLS=OFF
    -DBUILD_CURL_EXE=OFF -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF -DENABLE_CURL_MANUAL=OFF
    # TLS scenarios install their test CA from an in-memory blob. Avoid
    # auto-detecting and reparsing the container's host trust store on every
    # fuzz iteration, which is particularly expensive in the GnuTLS backend.
    -DCURL_CA_BUNDLE=none
    -DCURL_CA_PATH=none
    -DCURL_USE_LIBPSL=OFF
    # These protocol parsers have no feature bits. Make their coverage
    # dependencies explicit and verify curl's advertised protocol list too,
    # so a default change cannot silently turn a dedicated target into a URL
    # rejection benchmark.
    -DCURL_DISABLE_TELNET=OFF
    -DCURL_DISABLE_FTP=OFF
    -DCURL_DISABLE_TFTP=OFF
    -DCURL_DISABLE_GOPHER=OFF
    # Keep SCRAM recognized but unavailable so the SMTP and POP3 scenarios
    # exercise curl's blocked-SASL path deterministically.
    -DCURL_USE_GSASL=OFF
    # Keep the HTTPS resource-record parser available in every sanitizer
    # configuration, including MSan where this project deliberately omits a
    # TLS backend. ECH consumes these records when TLS is present, while the
    # standalone DoH target can exercise their wire decoder independently.
    -DUSE_HTTPSRR=ON
    -DZLIB_INCLUDE_DIR=${ZLIB_INSTALL_DIR}/include
    -DZLIB_LIBRARY=${ZLIB_STATIC_LIB}
    -DNGHTTP2_INCLUDE_DIR=${NGHTTP2_INSTALL_DIR}/include
    -DNGHTTP2_LIBRARY=${NGHTTP2_STATIC_LIB}
    -DZSTD_INCLUDE_DIR=${ZSTD_INSTALL_DIR}/include
    -DZSTD_LIBRARY=${ZSTD_STATIC_LIB}
    -DCURL_BROTLI=ON
    -DBROTLI_INCLUDE_DIR=${BROTLI_INSTALL_DIR}/include
    -DBROTLIDEC_LIBRARY=${BROTLI_DEC_STATIC_LIB}
    -DBROTLICOMMON_LIBRARY=${BROTLI_COMMON_STATIC_LIB}
    -DBROTLI_USE_STATIC_LIBS=ON
    -DLIBIDN2_INCLUDE_DIR=${LIBIDN2_INSTALL_DIR}/include
    -DLIBIDN2_LIBRARY=${LIBIDN2_STATIC_LIB}
    -DLDAP_INCLUDE_DIR=${OPENLDAP_INSTALL_DIR}/include
    -DLDAP_LIBRARY=${OPENLDAP_STATIC_LIB_LDAP}
    -DLDAP_LBER_LIBRARY=${OPENLDAP_STATIC_LIB_LBER}
)

if(CURL_FUZZER_ANALYSIS_BUILD)
    # curl's public C type-checking macros are compile-time diagnostics, not a
    # runtime fuzzing surface. Internal curl_easy_setopt calls otherwise expand
    # them into thousands of impossible coverage regions, especially in DoH.
    list(APPEND CURL_COMMON_CMAKE_ARGS -DCURL_DISABLE_TYPECHECK=ON)
endif()

# Baseline CFLAGS passed to curl's own CMake. Always defines UNITTESTS so
# the UNITTEST macro in curl_setup.h flips from `static` to empty, giving
# external linkage to parsers we want to fuzz directly (e.g. doh_resp_decode,
# doh_req_encode via fuzz_doh). The knock-on is a slightly larger libcurl.a
# with more exported symbols — harmless for every target.
set(_CURL_BASE_C_FLAGS "$ENV{CFLAGS} -DUNITTESTS")
set(_CURL_BASE_CXX_FLAGS "$ENV{CXXFLAGS} -DUNITTESTS")

# The structured TLS peers retain one live session export and immediately
# import its copied representation. Enable curl's experimental API in every
# build that has a TLS backend; the backend-free MSan build remains unchanged.
set(CURL_TLS_SESSION_EXPORT_CMAKE_ARGS -DUSE_SSLS_EXPORT=ON)

# If coverage is requested, layer the instrumentation flags on top. CMake
# treats the list elements here as space-separated once rendered into
# CMAKE_C_FLAGS / CXX_FLAGS on curl's own CMake command line, so we pass them
# as a single string.
if(ENABLE_COVERAGE)
    string(REPLACE ";" " " _COV_COMPILE_FLAGS_STR "${COVERAGE_COMPILE_FLAGS}")
    set(_CURL_BASE_C_FLAGS "${_CURL_BASE_C_FLAGS} ${_COV_COMPILE_FLAGS_STR}")
    set(_CURL_BASE_CXX_FLAGS "${_CURL_BASE_CXX_FLAGS} ${_COV_COMPILE_FLAGS_STR}")
endif()

set(CURL_DEFAULT_CMAKE_ARGS
    -DCMAKE_INSTALL_PREFIX=${CURL_INSTALL_DIR}
    ${CURL_COMMON_CMAKE_ARGS}
    "-DCMAKE_C_FLAGS=${_CURL_BASE_C_FLAGS}"
    "-DCMAKE_CXX_FLAGS=${_CURL_BASE_CXX_FLAGS}"
)
if(TARGET openssl_external)
    list(APPEND CURL_DEFAULT_CMAKE_ARGS
        ${CURL_TLS_SESSION_EXPORT_CMAKE_ARGS}
        -DCURL_ENABLE_SSL=ON
        -DCURL_USE_OPENSSL=ON
        -DCURL_USE_GNUTLS=OFF
        -DCURL_USE_MBEDTLS=OFF
        -DOPENSSL_ROOT_DIR=${OPENSSL_INSTALL_DIR}
        -DCURL_DISABLE_HTTPSIG=OFF
        -DUSE_ECH=ON)
else()
    list(APPEND CURL_DEFAULT_CMAKE_ARGS
        -DCURL_USE_OPENSSL=OFF
        -DCURL_USE_GNUTLS=OFF
        -DCURL_USE_MBEDTLS=OFF)
endif()

if(BUILD_MBEDTLS_VARIANT)
    set(CURL_MBEDTLS_CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${CURL_MBEDTLS_INSTALL_DIR}
        ${CURL_COMMON_CMAKE_ARGS}
        ${CURL_TLS_SESSION_EXPORT_CMAKE_ARGS}
        "-DCMAKE_C_FLAGS=${_CURL_BASE_C_FLAGS}"
        "-DCMAKE_CXX_FLAGS=${_CURL_BASE_CXX_FLAGS}"
        ${MBEDTLS_CURL_CMAKE_ARGS}
        # curl has no mbedTLS implementation for HTTP Message Signatures or
        # ECH. Disable them explicitly so a curl default cannot silently add
        # a second TLS backend or make this lane's feature set ambiguous.
        -DCURL_DISABLE_HTTPSIG=ON
        -DUSE_ECH=OFF
    )
endif()

if(BUILD_GNUTLS_VARIANT)
    set(CURL_GNUTLS_CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${CURL_GNUTLS_INSTALL_DIR}
        ${CURL_COMMON_CMAKE_ARGS}
        ${CURL_TLS_SESSION_EXPORT_CMAKE_ARGS}
        # Nettle's public bignum.h includes gmp.h. Keep curl's Ed25519 build
        # on the vendored GMP headers rather than whichever version happens
        # to be installed on the host.
        "-DCMAKE_C_FLAGS=${_CURL_BASE_C_FLAGS} -I${GNUTLS_GMP_INCLUDE_DIR}"
        "-DCMAKE_CXX_FLAGS=${_CURL_BASE_CXX_FLAGS} -I${GNUTLS_GMP_INCLUDE_DIR}"
        ${GNUTLS_CURL_CMAKE_ARGS}
        # GnuTLS carries a private libunistring in this hermetic build. Linking
        # curl's bundled libidn2 (and its own libunistring copy) into the same
        # executable would make symbol resolution depend on archive order.
        # The default curl build retains IDN coverage.
        -DUSE_LIBIDN2=OFF
        -DCURL_DISABLE_HTTPSIG=OFF
        -DUSE_ECH=OFF
    )
endif()

if(BUILD_HTTP3_VARIANT)
    set(CURL_HTTP3_CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${CURL_HTTP3_INSTALL_DIR}
        ${CURL_COMMON_CMAKE_ARGS}
        ${CURL_TLS_SESSION_EXPORT_CMAKE_ARGS}
        "-DCMAKE_C_FLAGS=${_CURL_BASE_C_FLAGS}"
        "-DCMAKE_CXX_FLAGS=${_CURL_BASE_CXX_FLAGS}"
        -DCURL_ENABLE_SSL=ON
        -DCURL_USE_OPENSSL=ON
        -DCURL_USE_GNUTLS=OFF
        -DCURL_USE_MBEDTLS=OFF
        -DOPENSSL_ROOT_DIR=${HTTP3_OPENSSL_INSTALL_DIR}
        ${HTTP3_CURL_CMAKE_ARGS}
        -DCURL_DISABLE_HTTPSIG=OFF
        -DUSE_ECH=ON
    )
endif()

function(curl_add_external_variant _target _install_dir)
    cmake_parse_arguments(VARIANT "" "" "CMAKE_ARGS;SOURCE_ARGS;DEPENDS" ${ARGN})
    ExternalProject_Add(${_target}
        ${VARIANT_SOURCE_ARGS}
        PATCH_COMMAND ${CMAKE_COMMAND} -E echo "pre-build commands"
        INSTALL_COMMAND
            ${CMAKE_COMMAND} -E remove_directory ${_install_dir}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_install_dir}/lib
        COMMAND ${CMAKE_COMMAND} -E make_directory
            ${_install_dir}/include/curl
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_install_dir}/utfuzzer
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            <SOURCE_DIR>/include/curl ${_install_dir}/include/curl
        COMMAND ${CMAKE_COMMAND} -E rm -f
            ${_install_dir}/include/curl/Makefile.am
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <BINARY_DIR>/lib/libcurl.a ${_install_dir}/lib/libcurl.a
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            <SOURCE_DIR>/lib/bufq.h ${_install_dir}/utfuzzer/
        COMMAND ${CMAKE_COMMAND} -E touch
            ${_install_dir}/utfuzzer/curl_setup.h
        CMAKE_ARGS ${VARIANT_CMAKE_ARGS}
        BUILD_BYPRODUCTS ${_install_dir}/lib/libcurl.a
    )
    add_dependencies(${_target} ${VARIANT_DEPENDS})
endfunction()

# Conditionally use the source directory supplied by OSS-Fuzz. The standalone
# fallback lets the primary project perform the single clone; additional
# backend builds then wait for and reuse that checkout rather than creating
# extra source paths in LLVM coverage data.
if(NOT "$ENV{CURL_SOURCE_DIR}" STREQUAL "")
    message(STATUS "Building curl variants from source directory: $ENV{CURL_SOURCE_DIR}")
    set(CURL_DEFAULT_SOURCE_ARGS
        SOURCE_DIR $ENV{CURL_SOURCE_DIR}
        DOWNLOAD_COMMAND ""
        UPDATE_COMMAND "")
else()
    message(STATUS "Building curl variants from git master")
    set(CURL_DEFAULT_SOURCE_ARGS
        GIT_REPOSITORY https://github.com/curl/curl
        GIT_SHALLOW 1
        PREFIX ${CMAKE_BINARY_DIR}/curl)
endif()

set(CURL_COMMON_DEPS
    nghttp2_external
    zlib_external
    zstd_external
    brotli_external
    openldap_external
)
set(CURL_DEPS ${CURL_COMMON_DEPS} libidn2_external ${OPENSSL_DEP})
curl_add_external_variant(curl_external ${CURL_INSTALL_DIR}
    CMAKE_ARGS ${CURL_DEFAULT_CMAKE_ARGS}
    SOURCE_ARGS ${CURL_DEFAULT_SOURCE_ARGS}
    DEPENDS ${CURL_DEPS})

if(BUILD_GNUTLS_VARIANT OR BUILD_MBEDTLS_VARIANT OR BUILD_HTTP3_VARIANT)
    if(NOT "$ENV{CURL_SOURCE_DIR}" STREQUAL "")
        set(CURL_TLS_VARIANT_SOURCE_ARGS
            SOURCE_DIR $ENV{CURL_SOURCE_DIR}
            DOWNLOAD_COMMAND ""
            UPDATE_COMMAND "")
        set(CURL_TLS_VARIANT_SOURCE_DEP "")
    else()
        ExternalProject_Get_Property(curl_external SOURCE_DIR)
        set(CURL_SHARED_SOURCE_DIR ${SOURCE_DIR})
        unset(SOURCE_DIR)
        set(CURL_TLS_VARIANT_SOURCE_ARGS
            SOURCE_DIR ${CURL_SHARED_SOURCE_DIR}
            DOWNLOAD_COMMAND ${CMAKE_COMMAND} -E echo
                "Reusing curl source from curl_external"
            UPDATE_COMMAND "")
        # The download step is part of curl_external in standalone builds.
        # Waiting for that project avoids racing a configure against its clone.
        set(CURL_TLS_VARIANT_SOURCE_DEP curl_external)
    endif()
endif()

if(BUILD_HTTP3_VARIANT)
    set(CURL_HTTP3_DEPS
        ${CURL_COMMON_DEPS}
        libidn2_external
        ${HTTP3_EXTERNAL_DEP}
        ${CURL_TLS_VARIANT_SOURCE_DEP})
    curl_add_external_variant(curl_http3_external
        ${CURL_HTTP3_INSTALL_DIR}
        CMAKE_ARGS ${CURL_HTTP3_CMAKE_ARGS}
        SOURCE_ARGS ${CURL_TLS_VARIANT_SOURCE_ARGS}
        DEPENDS ${CURL_HTTP3_DEPS})
endif()

if(BUILD_GNUTLS_VARIANT)
    set(CURL_GNUTLS_DEPS
        ${CURL_COMMON_DEPS}
        ${GNUTLS_EXTERNAL_DEP}
        ${CURL_TLS_VARIANT_SOURCE_DEP})
    curl_add_external_variant(curl_gnutls_external
        ${CURL_GNUTLS_INSTALL_DIR}
        CMAKE_ARGS ${CURL_GNUTLS_CMAKE_ARGS}
        SOURCE_ARGS ${CURL_TLS_VARIANT_SOURCE_ARGS}
        DEPENDS ${CURL_GNUTLS_DEPS})
endif()

if(BUILD_MBEDTLS_VARIANT)
    set(CURL_MBEDTLS_DEPS
        ${CURL_COMMON_DEPS}
        libidn2_external
        ${MBEDTLS_EXTERNAL_DEP}
        ${CURL_TLS_VARIANT_SOURCE_DEP})
    curl_add_external_variant(curl_mbedtls_external
        ${CURL_MBEDTLS_INSTALL_DIR}
        CMAKE_ARGS ${CURL_MBEDTLS_CMAKE_ARGS}
        SOURCE_ARGS ${CURL_TLS_VARIANT_SOURCE_ARGS}
        DEPENDS ${CURL_MBEDTLS_DEPS})
endif()

# Direct parser fuzzers intentionally use a small number of curl-private
# UNITTESTS entrypoints. Obtain the ExternalProject's real source and generated
# config directories instead of duplicating private C layouts in C++.
ExternalProject_Get_Property(curl_external SOURCE_DIR BINARY_DIR)
set(CURL_PRIVATE_INCLUDE_DIRS ${SOURCE_DIR}/lib ${BINARY_DIR}/lib)
unset(SOURCE_DIR)
unset(BINARY_DIR)

set(CURL_STATIC_LIB ${CURL_INSTALL_DIR}/lib/libcurl.a)
set(CURL_GNUTLS_STATIC_LIB
    ${CURL_GNUTLS_INSTALL_DIR}/lib/libcurl.a)
set(CURL_MBEDTLS_STATIC_LIB
    ${CURL_MBEDTLS_INSTALL_DIR}/lib/libcurl.a)
set(CURL_HTTP3_STATIC_LIB
    ${CURL_HTTP3_INSTALL_DIR}/lib/libcurl.a)

# Now it's time for the main targets!

# Paths to curl install (adjust as needed)
set(CURL_INCLUDE_DIRS
    ${CURL_INSTALL_DIR}/include
    ${CURL_INSTALL_DIR}/utfuzzer
)
set(CURL_LIB_DIR ${CURL_INSTALL_DIR}/lib)
set(CURL_GNUTLS_INCLUDE_DIRS
    ${CURL_GNUTLS_INSTALL_DIR}/include
    ${CURL_GNUTLS_INSTALL_DIR}/utfuzzer
)
set(CURL_MBEDTLS_INCLUDE_DIRS
    ${CURL_MBEDTLS_INSTALL_DIR}/include
    ${CURL_MBEDTLS_INSTALL_DIR}/utfuzzer
)
set(CURL_HTTP3_INCLUDE_DIRS
    ${CURL_HTTP3_INSTALL_DIR}/include
    ${CURL_HTTP3_INSTALL_DIR}/utfuzzer
)

# Fuzzing engine
if(NOT "$ENV{LIB_FUZZING_ENGINE}" STREQUAL "")
    # Check to see if ENV{LIB_FUZZING_ENGINE} is a file. If so, use it directly.
    # Otherwise, assume it's a flag to the compiler.
    if(EXISTS "$ENV{LIB_FUZZING_ENGINE}")
        message(STATUS "Using LIB_FUZZING_ENGINE file: $ENV{LIB_FUZZING_ENGINE}")
        set(LIB_FUZZING_ENGINE $ENV{LIB_FUZZING_ENGINE})
        set(LIB_FUZZING_ENGINE_FLAG "")
    else()
        message(STATUS "Using LIB_FUZZING_ENGINE as a compiler flag: $ENV{LIB_FUZZING_ENGINE}")
        set(LIB_FUZZING_ENGINE_FLAG $ENV{LIB_FUZZING_ENGINE})
    endif()
    set(LIB_FUZZING_ENGINE_DEP "")
else()
    message(STATUS "Compiling standaloneengine as LIB_FUZZING_ENGINE")
    add_library(standaloneengine STATIC standalone_fuzz_target_runner.cc)
    set(LIB_FUZZING_ENGINE ${CMAKE_BINARY_DIR}/libstandaloneengine.a)
    set(LIB_FUZZING_ENGINE_FLAG "")
    set(LIB_FUZZING_ENGINE_DEP standaloneengine)
endif()

# Common compiler flags
set(COMMON_FLAGS -g -DCURL_DISABLE_DEPRECATION ${COVERAGE_COMPILE_FLAGS})

# SSL_ERROR_SSL and SSL_ERROR_SYSCALL terminate an OpenSSL connection: no
# further I/O or SSL_shutdown call is permitted. Route TLS I/O through an ELF
# link wrapper so fuzzing reports the first forbidden call with the operation
# that produced the fatal SSL_get_error classification.
add_library(openssl_contract_checked INTERFACE)
set(OPENSSL_CONTRACT_SHIM_ACTIVE FALSE)
if(TARGET openssl_external)
    if(ENABLE_OPENSSL_CONTRACT_SHIM AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_library(openssl_contract_shim_objects OBJECT
            openssl_contract_shim.cc)
        target_compile_features(openssl_contract_shim_objects PRIVATE
            cxx_std_11)
        target_compile_options(openssl_contract_shim_objects PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(openssl_contract_shim_objects PRIVATE
            ${OPENSSL_INSTALL_DIR}/include)
        add_dependencies(openssl_contract_shim_objects openssl_external)

        include(${CMAKE_SOURCE_DIR}/cmake/OpenSSLContractApis.cmake)
        foreach(_openssl_api IN LISTS OPENSSL_CONTRACT_WRAPPED_APIS)
            target_link_options(openssl_contract_checked INTERFACE
                "LINKER:--wrap=${_openssl_api}")
        endforeach()
        target_link_libraries(openssl_contract_checked INTERFACE
            $<TARGET_OBJECTS:openssl_contract_shim_objects>)
        set(OPENSSL_CONTRACT_SHIM_ACTIVE TRUE)
    else()
        if(ENABLE_OPENSSL_CONTRACT_SHIM)
            message(WARNING
                "OpenSSL contract assertions require Linux with GNU or "
                "Clang; building without the shim")
        endif()
    endif()
endif()

# ZSTD_decompressStream leaves its context in an undefined state after an
# error. Route the relevant APIs through an ELF link wrapper so fuzzing reports
# attempts to decompress again before the context is reset or freed.
add_library(zstd_contract_checked INTERFACE)
set(ZSTD_CONTRACT_SHIM_ACTIVE FALSE)
if(TARGET zstd_external)
    if(ENABLE_ZSTD_CONTRACT_SHIM AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_library(zstd_contract_shim_objects OBJECT
            zstd_contract_shim.cc)
        target_compile_features(zstd_contract_shim_objects PRIVATE
            cxx_std_11)
        target_compile_options(zstd_contract_shim_objects PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(zstd_contract_shim_objects PRIVATE
            ${ZSTD_INSTALL_DIR}/include)
        add_dependencies(zstd_contract_shim_objects zstd_external)

        include(${CMAKE_SOURCE_DIR}/cmake/ZstdContractApis.cmake)
        foreach(_zstd_api IN LISTS ZSTD_CONTRACT_WRAPPED_APIS)
            target_link_options(zstd_contract_checked INTERFACE
                "LINKER:--wrap=${_zstd_api}")
        endforeach()
        target_link_libraries(zstd_contract_checked INTERFACE
            $<TARGET_OBJECTS:zstd_contract_shim_objects>)
        set(ZSTD_CONTRACT_SHIM_ACTIVE TRUE)
    else()
        if(ENABLE_ZSTD_CONTRACT_SHIM)
            message(WARNING
                "zstd contract assertions require Linux with GNU or Clang; "
                "building without the shim")
        endif()
    endif()
endif()

# nghttp2 documents every return below NGHTTP2_ERR_FATAL as terminal for that
# session: the application may only call nghttp2_session_del afterward. Route
# libcurl's complete session-bearing API surface through an ELF link wrapper so
# fuzzing reports a precise contract assertion at the first forbidden call.
add_library(nghttp2_contract_checked INTERFACE)
if(ENABLE_NGHTTP2_CONTRACT_SHIM AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    add_library(nghttp2_contract_shim_objects OBJECT
        nghttp2_contract_shim.cc)
    target_compile_features(nghttp2_contract_shim_objects PRIVATE cxx_std_11)
    target_compile_options(nghttp2_contract_shim_objects PRIVATE
        ${COMMON_FLAGS})
    target_include_directories(nghttp2_contract_shim_objects PRIVATE
        ${NGHTTP2_INSTALL_DIR}/include)
    add_dependencies(nghttp2_contract_shim_objects nghttp2_external)

    include(${CMAKE_SOURCE_DIR}/cmake/Nghttp2ContractApis.cmake)
    foreach(_nghttp2_api IN LISTS NGHTTP2_CONTRACT_WRAPPED_APIS)
        target_link_options(nghttp2_contract_checked INTERFACE
            "LINKER:--wrap=${_nghttp2_api}")
    endforeach()
    target_link_libraries(nghttp2_contract_checked INTERFACE
        $<TARGET_OBJECTS:nghttp2_contract_shim_objects>
        ${NGHTTP2_STATIC_LIB})
    set(NGHTTP2_CONTRACT_SHIM_ACTIVE TRUE)
else()
    target_link_libraries(nghttp2_contract_checked INTERFACE
        ${NGHTTP2_STATIC_LIB})
    set(NGHTTP2_CONTRACT_SHIM_ACTIVE FALSE)
    if(ENABLE_NGHTTP2_CONTRACT_SHIM)
        message(WARNING
            "nghttp2 contract assertions require Linux with GNU or Clang; "
            "linking nghttp2 without the shim")
    endif()
endif()

# NGTCP2_WRITE_STREAM_FLAG_MORE and NGTCP2_WRITE_DATAGRAM_FLAG_MORE can start a
# packet-coalescing transaction. Until ngtcp2 reaches the origin API's
# documented completion condition, subsequent writes must retain the same
# packet tuple and almost every other ngtcp2 API is forbidden. A connection
# error also leaves only terminal close handling, status inspection, and
# teardown available.
# Route connection calls through ELF link wrappers so violations identify the
# write that established the restriction and the forbidden operation.
add_library(ngtcp2_contract_checked INTERFACE)
set(NGTCP2_CONTRACT_SHIM_ACTIVE FALSE)
if(BUILD_HTTP3_VARIANT)
    if(ENABLE_NGTCP2_CONTRACT_SHIM AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_library(ngtcp2_contract_shim_objects OBJECT
            ngtcp2_contract_shim.cc)
        target_compile_features(ngtcp2_contract_shim_objects PRIVATE
            cxx_std_11)
        target_compile_options(ngtcp2_contract_shim_objects PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(ngtcp2_contract_shim_objects PRIVATE
            ${HTTP3_NGTCP2_INCLUDE_DIR})
        add_dependencies(ngtcp2_contract_shim_objects
            http3_ngtcp2_external)

        include(${CMAKE_SOURCE_DIR}/cmake/NGTCP2ContractApis.cmake)
        foreach(_ngtcp2_api IN LISTS NGTCP2_CONTRACT_WRAPPED_APIS)
            target_link_options(ngtcp2_contract_checked INTERFACE
                "LINKER:--wrap=${_ngtcp2_api}")
        endforeach()
        target_link_libraries(ngtcp2_contract_checked INTERFACE
            $<TARGET_OBJECTS:ngtcp2_contract_shim_objects>)
        set(NGTCP2_CONTRACT_SHIM_ACTIVE TRUE)
    else()
        if(ENABLE_NGTCP2_CONTRACT_SHIM)
            message(WARNING
                "ngtcp2 contract assertions require Linux with GNU or "
                "Clang; building without the shim")
        endif()
    endif()
endif()

set(CURL_STATIC_DEPENDENCY_LIBS
    nghttp2_contract_checked
    openssl_contract_checked
    ${OPENSSL_STATIC_LIB}
    ${ZLIB_STATIC_LIB}
    zstd_contract_checked
    ${ZSTD_STATIC_LIB}
    ${BROTLI_STATIC_LIBS}
    ${LIBIDN2_STATIC_LIB}
    ${OPENLDAP_STATIC_LIB_LDAP}
    ${OPENLDAP_STATIC_LIB_LBER}
)

# Keep the libcurl client backend separate from the OpenSSL-based mock peer.
# A final executable links one client bundle; non-OpenSSL proto bundles add
# OpenSSL only to satisfy the server-side TLS implementation.
add_library(curl_client_default INTERFACE)
target_include_directories(curl_client_default INTERFACE ${CURL_INCLUDE_DIRS})
target_link_libraries(curl_client_default INTERFACE
    ${CURL_STATIC_LIB}
    ${CURL_STATIC_DEPENDENCY_LIBS}
    pthread
    m)
add_dependencies(curl_client_default curl_external ${CURL_DEPS})

if(TARGET openssl_external)
    add_library(curl_tls_mock_openssl INTERFACE)
    target_include_directories(curl_tls_mock_openssl INTERFACE
        ${OPENSSL_INSTALL_DIR}/include)
    target_link_libraries(curl_tls_mock_openssl INTERFACE
        openssl_contract_checked
        ${OPENSSL_STATIC_LIB})
    add_dependencies(curl_tls_mock_openssl openssl_external)
endif()

if(BUILD_HTTP3_VARIANT)
    add_library(curl_client_http3 INTERFACE)
    target_include_directories(curl_client_http3 INTERFACE
        ${CURL_HTTP3_INCLUDE_DIRS})
    target_link_libraries(curl_client_http3 INTERFACE
        ${CURL_HTTP3_STATIC_LIB}
        openssl_contract_checked
        ngtcp2_contract_checked
        curl_fuzzer::http3_dependencies
        nghttp2_contract_checked
        ${ZLIB_STATIC_LIB}
        zstd_contract_checked
        ${ZSTD_STATIC_LIB}
        ${BROTLI_STATIC_LIBS}
        ${LIBIDN2_STATIC_LIB}
        ${OPENLDAP_STATIC_LIB_LDAP}
        ${OPENLDAP_STATIC_LIB_LBER}
        pthread
        m)
    add_dependencies(curl_client_http3
        curl_http3_external ${CURL_HTTP3_DEPS})
endif()

if(BUILD_MBEDTLS_VARIANT)
    add_library(curl_client_mbedtls INTERFACE)
    target_include_directories(curl_client_mbedtls INTERFACE
        ${CURL_MBEDTLS_INCLUDE_DIRS})
    target_link_libraries(curl_client_mbedtls INTERFACE
        ${CURL_MBEDTLS_STATIC_LIB}
        nghttp2_contract_checked
        curl_fuzzer::mbedtls_dependencies
        ${ZLIB_STATIC_LIB}
        zstd_contract_checked
        ${ZSTD_STATIC_LIB}
        ${BROTLI_STATIC_LIBS}
        ${LIBIDN2_STATIC_LIB}
        ${OPENLDAP_STATIC_LIB_LDAP}
        ${OPENLDAP_STATIC_LIB_LBER}
        pthread
        m)
    add_dependencies(curl_client_mbedtls
        curl_mbedtls_external ${CURL_MBEDTLS_DEPS})

    add_library(curl_proto_client_mbedtls INTERFACE)
    target_link_libraries(curl_proto_client_mbedtls INTERFACE
        curl_tls_mock_openssl
        curl_client_mbedtls)
    add_dependencies(curl_proto_client_mbedtls
        curl_mbedtls_external openssl_external)
endif()

if(BUILD_GNUTLS_VARIANT)
    add_library(curl_client_gnutls INTERFACE)
    target_include_directories(curl_client_gnutls INTERFACE
        ${CURL_GNUTLS_INCLUDE_DIRS})
    target_link_libraries(curl_client_gnutls INTERFACE
        ${CURL_GNUTLS_STATIC_LIB}
        nghttp2_contract_checked
        curl_fuzzer::gnutls_dependencies
        ${ZLIB_STATIC_LIB}
        zstd_contract_checked
        ${ZSTD_STATIC_LIB}
        ${BROTLI_STATIC_LIBS}
        ${OPENLDAP_STATIC_LIB_LDAP}
        ${OPENLDAP_STATIC_LIB_LBER}
        pthread
        m)
    add_dependencies(curl_client_gnutls
        curl_gnutls_external ${CURL_GNUTLS_DEPS})

    add_library(curl_proto_client_gnutls INTERFACE)
    target_link_libraries(curl_proto_client_gnutls INTERFACE
        curl_tls_mock_openssl
        curl_client_gnutls)
    add_dependencies(curl_proto_client_gnutls
        curl_gnutls_external openssl_external)
endif()

set(COMMON_LINK_LIBS
    curl_client_default
    ${LIB_FUZZING_ENGINE}
)
set(COMMON_LINK_OPTIONS ${LIB_FUZZING_ENGINE_FLAG} ${COVERAGE_LINK_FLAGS})

# Curl tracks its own master branch in standalone builds, and ngtcp2 changes
# when its pinned release advances. Fail the fuzz build if either adds an SSL
# API without classifying it as contract-checked I/O or a safe non-I/O call.
set(OPENSSL_CONTRACT_DEP "")
if(OPENSSL_CONTRACT_SHIM_ACTIVE)
    function(add_openssl_contract_surface_check _target _archive
             _archive_target _client_target)
        set(_stamp ${CMAKE_BINARY_DIR}/${_target}.checked)
        add_custom_command(
            OUTPUT ${_stamp}
            COMMAND ${CMAKE_COMMAND}
                "-DNM=${CMAKE_NM}"
                "-DARCHIVE=${_archive}"
                "-DWRAPPED_APIS=${OPENSSL_CONTRACT_WRAPPED_APIS}"
                "-DALLOWED_APIS=${OPENSSL_CONTRACT_ALLOWED_APIS}"
                -P
                ${CMAKE_SOURCE_DIR}/scripts/check_openssl_contract_symbols.cmake
            COMMAND ${CMAKE_COMMAND} -E touch ${_stamp}
            DEPENDS
                ${_archive_target}
                ${_archive}
                ${CMAKE_SOURCE_DIR}/cmake/OpenSSLContractApis.cmake
                ${CMAKE_SOURCE_DIR}/scripts/check_openssl_contract_symbols.cmake
            VERBATIM)
        add_custom_target(${_target} DEPENDS ${_stamp})
        add_dependencies(${_client_target} ${_target})
    endfunction()

    add_openssl_contract_surface_check(
        openssl_contract_surface_check
        ${CURL_STATIC_LIB}
        curl_external
        curl_client_default)
    set(OPENSSL_CONTRACT_DEP openssl_contract_surface_check)

    if(BUILD_HTTP3_VARIANT)
        add_openssl_contract_surface_check(
            openssl_contract_surface_check_http3
            ${CURL_HTTP3_STATIC_LIB}
            curl_http3_external
            curl_client_http3)
        add_openssl_contract_surface_check(
            openssl_contract_surface_check_ngtcp2_crypto
            ${HTTP3_NGTCP2_CRYPTO_OSSL_STATIC_LIB}
            http3_ngtcp2_external
            curl_client_http3)
    endif()
endif()

# Every libcurl archive linked with zstd must keep its public API use in this
# explicit catalog. A new call therefore requires deciding whether it observes
# or changes the poisoned decompression-context state.
set(ZSTD_CONTRACT_DEP "")
if(ZSTD_CONTRACT_SHIM_ACTIVE)
    function(add_zstd_contract_surface_check _target _archive
             _archive_target _client_target)
        set(_stamp ${CMAKE_BINARY_DIR}/${_target}.checked)
        add_custom_command(
            OUTPUT ${_stamp}
            COMMAND ${CMAKE_COMMAND}
                "-DNM=${CMAKE_NM}"
                "-DARCHIVE=${_archive}"
                "-DWRAPPED_APIS=${ZSTD_CONTRACT_WRAPPED_APIS}"
                "-DALLOWED_APIS=${ZSTD_CONTRACT_ALLOWED_APIS}"
                -P
                ${CMAKE_SOURCE_DIR}/scripts/check_zstd_contract_symbols.cmake
            COMMAND ${CMAKE_COMMAND} -E touch ${_stamp}
            DEPENDS
                ${_archive_target}
                ${_archive}
                ${CMAKE_SOURCE_DIR}/cmake/ZstdContractApis.cmake
                ${CMAKE_SOURCE_DIR}/scripts/check_zstd_contract_symbols.cmake
            VERBATIM)
        add_custom_target(${_target} DEPENDS ${_stamp})
        add_dependencies(${_client_target} ${_target})
    endfunction()

    add_zstd_contract_surface_check(
        zstd_contract_surface_check
        ${CURL_STATIC_LIB}
        curl_external
        curl_client_default)
    set(ZSTD_CONTRACT_DEP zstd_contract_surface_check)

    if(BUILD_HTTP3_VARIANT)
        add_zstd_contract_surface_check(
            zstd_contract_surface_check_http3
            ${CURL_HTTP3_STATIC_LIB}
            curl_http3_external
            curl_client_http3)
    endif()
    if(BUILD_MBEDTLS_VARIANT)
        add_zstd_contract_surface_check(
            zstd_contract_surface_check_mbedtls
            ${CURL_MBEDTLS_STATIC_LIB}
            curl_mbedtls_external
            curl_client_mbedtls)
    endif()
    if(BUILD_GNUTLS_VARIANT)
        add_zstd_contract_surface_check(
            zstd_contract_surface_check_gnutls
            ${CURL_GNUTLS_STATIC_LIB}
            curl_gnutls_external
            curl_client_gnutls)
    endif()
endif()

# Curl tracks its own master branch in standalone builds, so fail the fuzz
# build if a future curl revision starts using a session-bearing nghttp2 API
# that is absent from the maintained wrapper surface. Check each configured
# libcurl variant independently because their feature sets can diverge.
set(NGHTTP2_CONTRACT_DEP "")
if(NGHTTP2_CONTRACT_SHIM_ACTIVE)
    function(add_nghttp2_contract_surface_check _target _archive
             _archive_target _client_target)
        set(_stamp ${CMAKE_BINARY_DIR}/${_target}.checked)
        add_custom_command(
            OUTPUT ${_stamp}
            COMMAND ${CMAKE_COMMAND}
                "-DNM=${CMAKE_NM}"
                "-DARCHIVE=${_archive}"
                "-DWRAPPED_APIS=${NGHTTP2_CONTRACT_WRAPPED_APIS}"
                -P
                ${CMAKE_SOURCE_DIR}/scripts/check_nghttp2_contract_symbols.cmake
            COMMAND ${CMAKE_COMMAND} -E touch ${_stamp}
            DEPENDS
                ${_archive_target}
                ${_archive}
                ${CMAKE_SOURCE_DIR}/cmake/Nghttp2ContractApis.cmake
                ${CMAKE_SOURCE_DIR}/scripts/check_nghttp2_contract_symbols.cmake
            VERBATIM)
        add_custom_target(${_target} DEPENDS ${_stamp})
        # Dependencies attached to an INTERFACE library propagate to every
        # executable that links that client bundle.
        add_dependencies(${_client_target} ${_target})
    endfunction()

    add_nghttp2_contract_surface_check(
        nghttp2_contract_surface_check
        ${CURL_STATIC_LIB}
        curl_external
        curl_client_default)
    set(NGHTTP2_CONTRACT_DEP nghttp2_contract_surface_check)

    if(BUILD_GNUTLS_VARIANT)
        add_nghttp2_contract_surface_check(
            nghttp2_contract_surface_check_gnutls
            ${CURL_GNUTLS_STATIC_LIB}
            curl_gnutls_external
            curl_client_gnutls)
    endif()
    if(BUILD_MBEDTLS_VARIANT)
        add_nghttp2_contract_surface_check(
            nghttp2_contract_surface_check_mbedtls
            ${CURL_MBEDTLS_STATIC_LIB}
            curl_mbedtls_external
            curl_client_mbedtls)
    endif()
    if(BUILD_HTTP3_VARIANT)
        add_nghttp2_contract_surface_check(
            nghttp2_contract_surface_check_http3
            ${CURL_HTTP3_STATIC_LIB}
            curl_http3_external
            curl_client_http3)
    endif()
endif()

# Curl follows master while ngtcp2 is pinned independently. Fail the fuzz build
# if the HTTP/3 archive or in-process peer starts calling an ngtcp2 API that has
# not been marked as transaction-checked or explicitly safe.
set(NGTCP2_CONTRACT_DEP "")
if(NGTCP2_CONTRACT_SHIM_ACTIVE)
    function(add_ngtcp2_contract_surface_check _target _binary
             _binary_target _consumer_target)
        set(_stamp ${CMAKE_BINARY_DIR}/${_target}.checked)
        add_custom_command(
            OUTPUT ${_stamp}
            COMMAND ${CMAKE_COMMAND}
                "-DNM=${CMAKE_NM}"
                "-DARCHIVE=${_binary}"
                "-DWRAPPED_APIS=${NGTCP2_CONTRACT_WRAPPED_APIS}"
                "-DALLOWED_APIS=${NGTCP2_CONTRACT_ALLOWED_APIS}"
                -P
                ${CMAKE_SOURCE_DIR}/scripts/check_ngtcp2_contract_symbols.cmake
            COMMAND ${CMAKE_COMMAND} -E touch ${_stamp}
            DEPENDS
                ${_binary_target}
                ${_binary}
                ${CMAKE_SOURCE_DIR}/cmake/NGTCP2ContractApis.cmake
                ${CMAKE_SOURCE_DIR}/scripts/check_ngtcp2_contract_symbols.cmake
            VERBATIM)
        add_custom_target(${_target} DEPENDS ${_stamp})
        add_dependencies(${_consumer_target} ${_target})
    endfunction()

    add_ngtcp2_contract_surface_check(
        ngtcp2_contract_surface_check_http3
        ${CURL_HTTP3_STATIC_LIB}
        curl_http3_external
        curl_client_http3)
    set(NGTCP2_CONTRACT_DEP ngtcp2_contract_surface_check_http3)
endif()

# Ensure that curl and its dependencies are built before the fuzzers
set(FUZZ_DEPS curl_external ${CURL_DEPS} ${LIB_FUZZING_ENGINE_DEP}
    ${OPENSSL_CONTRACT_DEP} ${ZSTD_CONTRACT_DEP} ${NGHTTP2_CONTRACT_DEP}
    ${NGTCP2_CONTRACT_DEP})

include(CTest)
if(BUILD_TESTING)
    # Kept separate from `fuzz` so OSS-Fuzz packaging does not build test-only
    # binaries. mainline.sh builds this target and then invokes CTest.
    add_custom_target(fuzzer_unit_tests)

    # CURL_BROTLI=ON makes a missing library a configure error; this runtime
    # check also prevents a future curl/CMake change from silently producing a
    # library whose advertised feature set no longer matches the seeded corpus.
    add_executable(curl_features_test tests/curl_features_test.cc)
    target_compile_features(curl_features_test PRIVATE cxx_std_11)
    target_compile_options(curl_features_test PRIVATE ${COMMON_FLAGS})
    target_link_libraries(curl_features_test PRIVATE curl_client_default)
    target_link_options(curl_features_test PRIVATE ${COVERAGE_LINK_FLAGS})
    if(TARGET openssl_external)
        target_compile_definitions(curl_features_test PRIVATE
            CURL_FUZZER_EXPECT_OPENSSL_EXPERIMENTAL_FEATURES)
    endif()
    add_dependencies(curl_features_test curl_external ${CURL_DEPS})
    add_test(NAME curl_features_test COMMAND curl_features_test)
    add_dependencies(fuzzer_unit_tests curl_features_test)

    if(BUILD_GNUTLS_VARIANT)
        add_executable(curl_gnutls_features_test tests/curl_features_test.cc)
        target_compile_features(curl_gnutls_features_test PRIVATE cxx_std_11)
        target_compile_options(curl_gnutls_features_test PRIVATE ${COMMON_FLAGS})
        target_compile_definitions(curl_gnutls_features_test PRIVATE
            CURL_FUZZER_EXPECT_GNUTLS
            CURL_FUZZER_EXPECT_HTTPSRR
            CURL_FUZZER_EXPECT_HTTPSIG)
        target_link_libraries(curl_gnutls_features_test PRIVATE
            curl_client_gnutls)
        target_link_options(curl_gnutls_features_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(curl_gnutls_features_test
            curl_gnutls_external ${CURL_GNUTLS_DEPS})
        add_test(NAME curl_gnutls_features_test
            COMMAND curl_gnutls_features_test)
        add_dependencies(fuzzer_unit_tests curl_gnutls_features_test)
    endif()

    if(BUILD_MBEDTLS_VARIANT)
        add_executable(curl_mbedtls_features_test tests/curl_features_test.cc)
        target_compile_features(curl_mbedtls_features_test PRIVATE cxx_std_11)
        target_compile_options(curl_mbedtls_features_test PRIVATE
            ${COMMON_FLAGS})
        target_compile_definitions(curl_mbedtls_features_test PRIVATE
            CURL_FUZZER_EXPECT_MBEDTLS
            CURL_FUZZER_EXPECT_HTTPSRR)
        target_link_libraries(curl_mbedtls_features_test PRIVATE
            curl_client_mbedtls)
        target_link_options(curl_mbedtls_features_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(curl_mbedtls_features_test
            curl_mbedtls_external ${CURL_MBEDTLS_DEPS})
        add_test(NAME curl_mbedtls_features_test
            COMMAND curl_mbedtls_features_test)
        add_dependencies(fuzzer_unit_tests curl_mbedtls_features_test)
    endif()

    if(BUILD_HTTP3_VARIANT)
        add_executable(curl_http3_features_test tests/curl_features_test.cc)
        target_compile_features(curl_http3_features_test PRIVATE cxx_std_11)
        target_compile_options(curl_http3_features_test PRIVATE ${COMMON_FLAGS})
        target_compile_definitions(curl_http3_features_test PRIVATE
            CURL_FUZZER_EXPECT_OPENSSL_EXPERIMENTAL_FEATURES
            CURL_FUZZER_EXPECT_HTTP3)
        target_link_libraries(curl_http3_features_test PRIVATE
            curl_client_http3)
        target_link_options(curl_http3_features_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(curl_http3_features_test
            curl_http3_external ${CURL_HTTP3_DEPS})
        add_test(NAME curl_http3_features_test
            COMMAND curl_http3_features_test)
        add_dependencies(fuzzer_unit_tests curl_http3_features_test)
    endif()

endif()

if(BUILD_TESTING)
    # Exercise watch exhaustion through the registered socket callback, both
    # with and without assertions. Test doubles provide libcurl's API here.
    foreach(_test multi_socket_driver_test multi_socket_driver_ndebug_test)
        add_executable(${_test}
            tests/multi_socket_driver_test.cc
            tests/multi_socket_driver_stubs.c
            proto_fuzzer/multi_socket_driver.cc)
        target_compile_features(${_test} PRIVATE cxx_std_17)
        target_compile_options(${_test} PRIVATE ${COMMON_FLAGS})
        target_include_directories(${_test} PRIVATE
            ${CURL_INCLUDE_DIRS}
            ${CMAKE_SOURCE_DIR})
        target_link_options(${_test} PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(${_test} curl_external)
        add_test(NAME ${_test} COMMAND ${_test})
        add_dependencies(fuzzer_unit_tests ${_test})
    endforeach()
    target_compile_definitions(multi_socket_driver_ndebug_test PRIVATE NDEBUG)

    add_executable(resolver_getaddrinfo_shim_test
        tests/resolver_getaddrinfo_shim_test.cc
        proto_fuzzer/resolver_getaddrinfo_shim.cc)
    target_compile_features(resolver_getaddrinfo_shim_test PRIVATE cxx_std_17)
    target_compile_options(resolver_getaddrinfo_shim_test PRIVATE ${COMMON_FLAGS})
    target_include_directories(resolver_getaddrinfo_shim_test PRIVATE
        ${CMAKE_SOURCE_DIR})
    target_link_libraries(resolver_getaddrinfo_shim_test PRIVATE pthread)
    target_link_options(resolver_getaddrinfo_shim_test PRIVATE ${COVERAGE_LINK_FLAGS})
    add_test(NAME resolver_getaddrinfo_shim_test
        COMMAND resolver_getaddrinfo_shim_test)
    add_dependencies(fuzzer_unit_tests resolver_getaddrinfo_shim_test)

    add_executable(resolver_queued_cancel_test
        tests/resolver_queued_cancel_test.cc
        proto_fuzzer/resolver_getaddrinfo_shim.cc)
    target_compile_features(resolver_queued_cancel_test PRIVATE cxx_std_17)
    target_compile_options(resolver_queued_cancel_test PRIVATE ${COMMON_FLAGS})
    target_include_directories(resolver_queued_cancel_test PRIVATE
        ${CMAKE_SOURCE_DIR})
    target_link_libraries(resolver_queued_cancel_test PRIVATE
        curl_client_default
        pthread)
    target_link_options(resolver_queued_cancel_test PRIVATE
        ${COVERAGE_LINK_FLAGS})
    add_dependencies(resolver_queued_cancel_test
        curl_external ${CURL_DEPS})
    add_test(NAME resolver_queued_cancel_test
        COMMAND resolver_queued_cancel_test)
    set_tests_properties(resolver_queued_cancel_test PROPERTIES TIMEOUT 10)
    add_dependencies(fuzzer_unit_tests resolver_queued_cancel_test)
    add_executable(fault_injection_test
        tests/fault_injection_test.cc
        proto_fuzzer/allocation_fault_injection.cc)
    target_compile_features(fault_injection_test PRIVATE cxx_std_17)
    target_compile_options(fault_injection_test PRIVATE ${COMMON_FLAGS})
    target_include_directories(fault_injection_test PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(fault_injection_test PRIVATE curl_client_default)
    target_link_options(fault_injection_test PRIVATE ${COVERAGE_LINK_FLAGS})
    add_dependencies(fault_injection_test curl_external ${CURL_DEPS})
    add_test(NAME fault_injection_test COMMAND fault_injection_test)
    add_dependencies(fuzzer_unit_tests fault_injection_test)

    add_executable(curl_global_lifecycle_test
        tests/curl_global_lifecycle_test.cc
        proto_fuzzer/allocation_fault_injection.cc
        proto_fuzzer/curl_global_lifecycle.cc)
    target_compile_features(curl_global_lifecycle_test PRIVATE cxx_std_17)
    target_compile_options(curl_global_lifecycle_test PRIVATE ${COMMON_FLAGS})
    target_include_directories(curl_global_lifecycle_test PRIVATE
        ${CMAKE_SOURCE_DIR})
    target_link_libraries(curl_global_lifecycle_test PRIVATE
        curl_client_default)
    target_link_options(curl_global_lifecycle_test PRIVATE
        ${COVERAGE_LINK_FLAGS})
    add_dependencies(curl_global_lifecycle_test curl_external ${CURL_DEPS})
    add_test(NAME curl_global_lifecycle_test
        COMMAND curl_global_lifecycle_test)
    add_dependencies(fuzzer_unit_tests curl_global_lifecycle_test)

    if(OPENSSL_CONTRACT_SHIM_ACTIVE)
        add_executable(openssl_contract_shim_test
            tests/openssl_contract_shim_test.cc)
        target_compile_features(openssl_contract_shim_test PRIVATE cxx_std_17)
        target_compile_options(openssl_contract_shim_test PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(openssl_contract_shim_test PRIVATE
            ${CMAKE_SOURCE_DIR}
            ${OPENSSL_INSTALL_DIR}/include)
        target_link_libraries(openssl_contract_shim_test PRIVATE
            openssl_contract_checked
            ${OPENSSL_STATIC_LIB}
            ${ZLIB_STATIC_LIB}
            ${CMAKE_DL_LIBS}
            pthread)
        target_link_options(openssl_contract_shim_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(openssl_contract_shim_test
            openssl_external
            zlib_external)
        add_test(NAME openssl_contract_shim_test
            COMMAND openssl_contract_shim_test)
        set_tests_properties(openssl_contract_shim_test PROPERTIES TIMEOUT 5)
        add_dependencies(fuzzer_unit_tests openssl_contract_shim_test)
    endif()

    if(ZSTD_CONTRACT_SHIM_ACTIVE)
        add_executable(zstd_contract_shim_test
            tests/zstd_contract_shim_test.cc)
        target_compile_features(zstd_contract_shim_test PRIVATE cxx_std_17)
        target_compile_options(zstd_contract_shim_test PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(zstd_contract_shim_test PRIVATE
            ${CMAKE_SOURCE_DIR}
            ${ZSTD_INSTALL_DIR}/include)
        target_link_libraries(zstd_contract_shim_test PRIVATE
            zstd_contract_checked
            ${ZSTD_STATIC_LIB}
            pthread)
        target_link_options(zstd_contract_shim_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(zstd_contract_shim_test zstd_external)
        add_test(NAME zstd_contract_shim_test
            COMMAND zstd_contract_shim_test)
        set_tests_properties(zstd_contract_shim_test PROPERTIES TIMEOUT 5)
        add_dependencies(fuzzer_unit_tests zstd_contract_shim_test)
    endif()

    if(NGHTTP2_CONTRACT_SHIM_ACTIVE)
        add_executable(nghttp2_contract_shim_test
            tests/nghttp2_contract_shim_test.cc)
        target_compile_features(nghttp2_contract_shim_test PRIVATE cxx_std_17)
        target_compile_options(nghttp2_contract_shim_test PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(nghttp2_contract_shim_test PRIVATE
            ${NGHTTP2_INSTALL_DIR}/include)
        target_link_libraries(nghttp2_contract_shim_test PRIVATE
            nghttp2_contract_checked
            pthread)
        target_link_options(nghttp2_contract_shim_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(nghttp2_contract_shim_test nghttp2_external)
        add_test(NAME nghttp2_contract_shim_test
            COMMAND nghttp2_contract_shim_test)
        set_tests_properties(nghttp2_contract_shim_test PROPERTIES TIMEOUT 5)
        add_dependencies(fuzzer_unit_tests nghttp2_contract_shim_test)
    endif()

    if(NGTCP2_CONTRACT_SHIM_ACTIVE)
        add_library(ngtcp2_contract_shim_test_objects OBJECT
            ngtcp2_contract_shim.cc)
        target_compile_features(ngtcp2_contract_shim_test_objects PRIVATE
            cxx_std_11)
        target_compile_definitions(ngtcp2_contract_shim_test_objects PRIVATE
            NGTCP2_CONTRACT_TESTING)
        target_compile_options(ngtcp2_contract_shim_test_objects PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(ngtcp2_contract_shim_test_objects PRIVATE
            ${HTTP3_NGTCP2_INCLUDE_DIR})
        add_dependencies(ngtcp2_contract_shim_test_objects
            http3_ngtcp2_external)

        add_library(ngtcp2_contract_test_checked INTERFACE)
        foreach(_ngtcp2_api IN LISTS NGTCP2_CONTRACT_WRAPPED_APIS)
            target_link_options(ngtcp2_contract_test_checked INTERFACE
                "LINKER:--wrap=${_ngtcp2_api}")
        endforeach()
        target_link_libraries(ngtcp2_contract_test_checked INTERFACE
            $<TARGET_OBJECTS:ngtcp2_contract_shim_test_objects>)

        add_executable(ngtcp2_contract_shim_test
            tests/ngtcp2_contract_shim_test.cc)
        target_compile_features(ngtcp2_contract_shim_test PRIVATE cxx_std_17)
        target_compile_options(ngtcp2_contract_shim_test PRIVATE
            ${COMMON_FLAGS})
        target_include_directories(ngtcp2_contract_shim_test PRIVATE
            ${CMAKE_SOURCE_DIR}
            ${HTTP3_NGTCP2_INCLUDE_DIR})
        target_link_libraries(ngtcp2_contract_shim_test PRIVATE
            ngtcp2_contract_test_checked
            ${HTTP3_NGTCP2_STATIC_LIB}
            pthread)
        target_link_options(ngtcp2_contract_shim_test PRIVATE
            ${COVERAGE_LINK_FLAGS})
        add_dependencies(ngtcp2_contract_shim_test
            http3_ngtcp2_external)
        add_test(NAME ngtcp2_contract_shim_test
            COMMAND ngtcp2_contract_shim_test)
        # Each negative case forks an ASan-instrumented child. Their cumulative
        # startup cost can exceed five seconds on a slower local/CI runner.
        set_tests_properties(ngtcp2_contract_shim_test PROPERTIES TIMEOUT 15)
        add_dependencies(fuzzer_unit_tests ngtcp2_contract_shim_test)
    endif()
endif()

# BUFQ fuzzer
add_executable(fuzz_bufq fuzz_bufq.cc)
target_compile_options(fuzz_bufq PRIVATE ${COMMON_FLAGS})
target_include_directories(fuzz_bufq PRIVATE ${CURL_INCLUDE_DIRS})
target_link_libraries(fuzz_bufq PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_bufq PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_bufq ${FUZZ_DEPS})

# URL fuzzer
add_executable(fuzz_url fuzz_url.cc)
target_compile_options(fuzz_url PRIVATE ${COMMON_FLAGS})
target_include_directories(fuzz_url PRIVATE ${CURL_INCLUDE_DIRS})
target_link_libraries(fuzz_url PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_url PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_url ${FUZZ_DEPS})

# DOH parser fuzzer. Forward-declares the UNITTEST-exposed entrypoints from
# lib/doh.c (doh_resp_decode, doh_req_encode, de_init, de_cleanup) so we don't
# have to pull in the full urldata.h include tree. Linkage depends on
# -DUNITTESTS being threaded through to curl's build — see CURL_CMAKE_ARGS.
add_executable(fuzz_doh fuzz_doh.cc)
target_compile_options(fuzz_doh PRIVATE ${COMMON_FLAGS})
target_include_directories(fuzz_doh PRIVATE ${CURL_INCLUDE_DIRS})
target_link_libraries(fuzz_doh PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_doh PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_doh ${FUZZ_DEPS})

# NETRC parser fuzzer. Curl_netrc_scan is exposed by curl's UNITTESTS build;
# the harness supplies a bounded anonymous file through /proc/self/fd.
add_executable(fuzz_netrc
    fuzz_netrc.cc
    proto_fuzzer/bounded_anonymous_input_file.cc)
target_compile_options(fuzz_netrc PRIVATE ${COMMON_FLAGS})
target_compile_definitions(fuzz_netrc PRIVATE
    BUILDING_LIBCURL
    DEBUGBUILD
    HAVE_CONFIG_H)
target_include_directories(fuzz_netrc PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CURL_INCLUDE_DIRS}
    ${CURL_PRIVATE_INCLUDE_DIRS})
target_link_libraries(fuzz_netrc PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_netrc PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_netrc ${FUZZ_DEPS})

# Private helper fuzzer. Its first input byte selects a bounded operation
# stream for ptrarray, dynhds, uint-spbset, hostcheck, memdebug, or
# cf-ip-happy. The UNITTESTS symbols come from the curl build configured above;
# this C++ target keeps ordinary private layouts and debug declarations from
# curl's headers.
add_executable(fuzz_private fuzz_private.cc)
target_compile_features(fuzz_private PRIVATE cxx_std_17)
target_compile_options(fuzz_private PRIVATE ${COMMON_FLAGS})
target_compile_definitions(fuzz_private PRIVATE
    BUILDING_LIBCURL
    DEBUGBUILD
    HAVE_CONFIG_H)
target_include_directories(fuzz_private BEFORE PRIVATE
    ${CURL_PRIVATE_INCLUDE_DIRS})
target_include_directories(fuzz_private PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CURL_INCLUDE_DIRS}
    ${NGHTTP2_INSTALL_DIR}/include)
target_link_libraries(fuzz_private PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_private PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_private ${FUZZ_DEPS})

# Numeric easy-option fuzzer. Fixed-size records select runtime catalog entries
# and exercise value boundaries without starting a transfer.
add_executable(fuzz_setopt fuzz_setopt.cc)
target_compile_features(fuzz_setopt PRIVATE cxx_std_17)
target_compile_options(fuzz_setopt PRIVATE ${COMMON_FLAGS})
target_include_directories(fuzz_setopt PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CURL_INCLUDE_DIRS})
target_link_libraries(fuzz_setopt PRIVATE ${COMMON_LINK_LIBS})
target_link_options(fuzz_setopt PRIVATE ${COMMON_LINK_OPTIONS})
add_dependencies(fuzz_setopt ${FUZZ_DEPS})

if(BUILD_TESTING)
    add_executable(fuzz_private_test
        tests/fuzz_private_test.cc
        fuzz_private.cc)
    target_compile_features(fuzz_private_test PRIVATE cxx_std_17)
    target_compile_options(fuzz_private_test PRIVATE ${COMMON_FLAGS})
    target_compile_definitions(fuzz_private_test PRIVATE
        BUILDING_LIBCURL
        DEBUGBUILD
        HAVE_CONFIG_H)
    target_include_directories(fuzz_private_test BEFORE PRIVATE
        ${CURL_PRIVATE_INCLUDE_DIRS})
    target_include_directories(fuzz_private_test PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CURL_INCLUDE_DIRS}
        ${NGHTTP2_INSTALL_DIR}/include)
    target_link_libraries(fuzz_private_test PRIVATE curl_client_default)
    target_link_options(fuzz_private_test PRIVATE ${COVERAGE_LINK_FLAGS})
    add_dependencies(fuzz_private_test ${FUZZ_DEPS})
    add_test(NAME fuzz_private_test COMMAND fuzz_private_test)
    set_tests_properties(fuzz_private_test PROPERTIES TIMEOUT 10)
    add_dependencies(fuzzer_unit_tests fuzz_private_test)

    add_executable(fuzz_setopt_test
        tests/fuzz_setopt_test.cc
        fuzz_setopt.cc)
    target_compile_features(fuzz_setopt_test PRIVATE cxx_std_17)
    target_compile_options(fuzz_setopt_test PRIVATE ${COMMON_FLAGS})
    target_include_directories(fuzz_setopt_test PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CURL_INCLUDE_DIRS})
    target_compile_definitions(fuzz_setopt_test PRIVATE
        FUZZ_SETOPT_CORPUS_DIR="${CMAKE_SOURCE_DIR}/corpora/fuzz_setopt")
    target_link_libraries(fuzz_setopt_test PRIVATE curl_client_default)
    target_link_options(fuzz_setopt_test PRIVATE ${COVERAGE_LINK_FLAGS})
    add_dependencies(fuzz_setopt_test ${FUZZ_DEPS})
    add_test(NAME fuzz_setopt_test COMMAND fuzz_setopt_test)
    set_tests_properties(fuzz_setopt_test PROPERTIES TIMEOUT 10)
    add_dependencies(fuzzer_unit_tests fuzz_setopt_test)
endif()

if(BUILD_TESTING AND ENABLE_COVERAGE)
    find_program(FUZZ_PRIVATE_COVERAGE_PYTHON NAMES python3 REQUIRED)
    find_program(FUZZ_PRIVATE_COVERAGE_LLVM_PROFDATA
        NAMES llvm-profdata REQUIRED)
    find_program(FUZZ_PRIVATE_COVERAGE_LLVM_COV NAMES llvm-cov REQUIRED)
    ExternalProject_Get_Property(curl_external SOURCE_DIR)
    set(FUZZ_PRIVATE_COVERAGE_CURL_SOURCE_DIR ${SOURCE_DIR})
    unset(SOURCE_DIR)
    add_test(NAME fuzz_private_coverage_test
        COMMAND ${FUZZ_PRIVATE_COVERAGE_PYTHON}
            ${CMAKE_SOURCE_DIR}/tests/check_fuzz_private_coverage.py
            --binary $<TARGET_FILE:fuzz_private>
            --corpus ${CMAKE_SOURCE_DIR}/corpora/fuzz_private
            --llvm-profdata ${FUZZ_PRIVATE_COVERAGE_LLVM_PROFDATA}
            --llvm-cov ${FUZZ_PRIVATE_COVERAGE_LLVM_COV}
            --curl-source ${FUZZ_PRIVATE_COVERAGE_CURL_SOURCE_DIR})
    set_tests_properties(fuzz_private_coverage_test PROPERTIES TIMEOUT 30)
    add_dependencies(fuzzer_unit_tests fuzz_private)
endif()

# Create a custom target for all fuzzers
add_custom_target(fuzz
    DEPENDS
        fuzz_bufq
        fuzz_url
        fuzz_doh
        fuzz_netrc
        fuzz_private
        fuzz_setopt
)

# -----------------------------------------------------------------------------
# Structured (libprotobuf-mutator) network target suite
#
# OSS-Fuzz supports i386 with AddressSanitizer, where
# the LPM/protobuf dependency stack is built and executed as 32-bit code.
# -----------------------------------------------------------------------------
if(NOT "$ENV{ARCHITECTURE}" STREQUAL "i386" OR
   "$ENV{SANITIZER}" STREQUAL "address")
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    get_filename_component(Python3_BIN_DIR "${Python3_EXECUTABLE}" DIRECTORY)
    set(PROTOBUF_PYTHON_CHECK
        "${Python3_BIN_DIR}/check_python_protobuf")
    if(NOT EXISTS "${PROTOBUF_PYTHON_CHECK}")
        message(FATAL_ERROR
            "The check_python_protobuf entry point is unavailable for "
            "${Python3_EXECUTABLE}. Install the repository tooling dependencies "
            "(for example, `uv sync`) and reconfigure.")
    endif()
    execute_process(
        COMMAND "${PROTOBUF_PYTHON_CHECK}"
        RESULT_VARIABLE PROTOBUF_PYTHON_RESULT
        ERROR_VARIABLE PROTOBUF_PYTHON_ERROR
        ERROR_STRIP_TRAILING_WHITESPACE)
    if(NOT PROTOBUF_PYTHON_RESULT EQUAL 0)
        message(FATAL_ERROR
            "The structured fuzzer schema generator dependency check failed for "
            "${PROTOBUF_PYTHON_CHECK}. Install the repository tooling dependencies "
            "(for example, `uv sync`) and reconfigure. ${PROTOBUF_PYTHON_ERROR}")
    endif()

    # renovate: datasource=github-tags depName=google/libprotobuf-mutator
    set(LPM_VERSION v1.5)
    set(LPM_BUILD_NAME lpm-${LPM_VERSION})
    set(LPM_INSTALL_DIR ${CMAKE_BINARY_DIR}/${LPM_BUILD_NAME}-install)
    set(LPM_STATIC_LIB ${LPM_INSTALL_DIR}/lib/libprotobuf-mutator.a)
    set(LPM_LIBFUZZER_LIB ${LPM_INSTALL_DIR}/lib/libprotobuf-mutator-libfuzzer.a)

    # LPM drops its bundled protobuf build *inside* its own build tree (not the
    # install prefix). These paths match the layout set up by
    # cmake/external/protobuf.cmake inside LPM v1.5. We don't use the system
    # libprotobuf because OSS-Fuzz forces -stdlib=libc++ whereas the distro
    # package is built against libstdc++, and the ABI mismatch breaks linking
    # (every std::string symbol ends up mangled as std::__1::basic_string and
    # the distro libprotobuf.so doesn't export it).
    set(LPM_PB_DIR ${CMAKE_BINARY_DIR}/${LPM_BUILD_NAME}/src/libprotobuf_mutator_external-build/external.protobuf)
    set(LPM_PB_INCLUDE ${LPM_PB_DIR}/include)
    set(LPM_PB_LIBDIR ${LPM_PB_DIR}/lib)
    set(LPM_PROTOC ${LPM_PB_DIR}/bin/protoc)
    set(LPM_PB_SOURCE_DIR ${LPM_PB_DIR}/src/external.protobuf)
    set(HOST_PROTOC_BUILD_DIR
        ${CMAKE_BINARY_DIR}/${LPM_BUILD_NAME}-host-protoc-build)
    set(HOST_PROTOC_INSTALL_DIR
        ${CMAKE_BINARY_DIR}/${LPM_BUILD_NAME}-host-protoc-install)
    set(HOST_PROTOC ${HOST_PROTOC_INSTALL_DIR}/bin/protoc)

    # A cache created before the clean host tool existed contains LPM's install
    # outputs but not its protobuf source. Rebuild LPM once in that case so the
    # MSan-only host build below has the exact matching source available.
    set(HOST_PROTOC_NEEDS_SOURCE FALSE)
    if("$ENV{SANITIZER}" STREQUAL "memory" AND NOT EXISTS ${HOST_PROTOC})
        set(HOST_PROTOC_NEEDS_SOURCE TRUE)
    endif()
    if(NOT EXISTS ${LPM_STATIC_LIB} OR NOT EXISTS ${LPM_PROTOC} OR
       (HOST_PROTOC_NEEDS_SOURCE AND
        NOT EXISTS ${LPM_PB_SOURCE_DIR}/CMakeLists.txt))
        ExternalProject_Add(libprotobuf_mutator_external
            GIT_REPOSITORY https://github.com/google/libprotobuf-mutator.git
            GIT_TAG ${LPM_VERSION}
            GIT_SHALLOW 1
            UPDATE_DISCONNECTED ON
            PREFIX ${CMAKE_BINARY_DIR}/${LPM_BUILD_NAME}
            CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${LPM_INSTALL_DIR}
                -DCMAKE_BUILD_TYPE=Release
                -DCMAKE_POSITION_INDEPENDENT_CODE=ON
                -DLIB_PROTO_MUTATOR_DOWNLOAD_PROTOBUF=ON
                -DLIB_PROTO_MUTATOR_TESTING=OFF
                -DLIB_PROTO_MUTATOR_EXAMPLES=OFF
            BUILD_BYPRODUCTS ${LPM_STATIC_LIB} ${LPM_LIBFUZZER_LIB} ${LPM_PROTOC}
            DOWNLOAD_NO_PROGRESS 1
        )
    else()
        message(STATUS "LPM already installed at ${LPM_INSTALL_DIR}, skipping build")
        add_custom_target(libprotobuf_mutator_external)
    endif()

    set(GENERATOR_PROTOC ${LPM_PROTOC})
    set(GENERATOR_PROTOC_DEP libprotobuf_mutator_external)
    if("$ENV{SANITIZER}" STREQUAL "memory")
        # LPM correctly instruments its bundled protobuf libraries, but that
        # also instruments protoc. A host tool linked to the runner's ordinary
        # libstdc++ produces false MSan reports before it can generate inputs.
        # Build protoc again from the same source with clean flags, while
        # retaining the instrumented libraries linked into the fuzz targets.
        if(NOT EXISTS ${HOST_PROTOC})
            add_custom_command(
                OUTPUT ${HOST_PROTOC}
                COMMAND ${CMAKE_COMMAND} -E env
                        --unset=CFLAGS --unset=CXXFLAGS
                        --unset=CPPFLAGS --unset=LDFLAGS
                        ${CMAKE_COMMAND}
                        -S ${LPM_PB_SOURCE_DIR}
                        -B ${HOST_PROTOC_BUILD_DIR}
                        -G "${CMAKE_GENERATOR}"
                        -DCMAKE_INSTALL_PREFIX=${HOST_PROTOC_INSTALL_DIR}
                        -DCMAKE_BUILD_TYPE=Release
                        -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
                        -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}
                        -DCMAKE_C_FLAGS=
                        -DCMAKE_CXX_FLAGS=
                        -DCMAKE_EXE_LINKER_FLAGS=
                        -DCMAKE_CXX_STANDARD=14
                        -Dprotobuf_INSTALL=ON
                        -Dprotobuf_BUILD_TESTS=OFF
                        -Dprotobuf_BUILD_CONFORMANCE=OFF
                        -Dprotobuf_BUILD_EXAMPLES=OFF
                        -Dprotobuf_BUILD_LIBUPB=OFF
                        -Dprotobuf_BUILD_SHARED_LIBS=OFF
                        -Dprotobuf_WITH_ZLIB=OFF
                COMMAND ${CMAKE_COMMAND} --build ${HOST_PROTOC_BUILD_DIR}
                        --config Release --target protoc --parallel
                COMMAND ${CMAKE_COMMAND} --install ${HOST_PROTOC_BUILD_DIR}
                        --config Release --component protoc
                DEPENDS libprotobuf_mutator_external
                COMMENT "Building uninstrumented host protoc"
                VERBATIM
            )
            add_custom_target(host_protoc DEPENDS ${HOST_PROTOC})
        else()
            add_custom_target(host_protoc)
            add_dependencies(host_protoc libprotobuf_mutator_external)
        endif()
        set(GENERATOR_PROTOC ${HOST_PROTOC})
        set(GENERATOR_PROTOC_DEP host_protoc)
    endif()

    # Cache every dependency needed by the structured fuzzers before building
    # curl or generated sources. MSan also needs its clean host protoc.
    add_dependencies(deps libprotobuf_mutator_external ${GENERATOR_PROTOC_DEP})

    # The checked-in schema is the authoring and eligibility authority. Compile
    # it to a descriptor first, then derive a metadata-free authoring view, the
    # generic runtime representation, and one restricted mutation root per
    # TargetProfile. Only those derived schemas are compiled into binaries.
    set(CURL_HEADER ${CURL_INSTALL_DIR}/include/curl/curl.h)
    set(PROTO_FUZZER_SCHEMA_DIR ${CMAKE_BINARY_DIR}/schemas)
    set(PROTO_FUZZER_GENERATED_DIR ${CMAKE_BINARY_DIR}/schema_eligibility)
    set(PROTO_FUZZER_PROFILE_DIR ${PROTO_FUZZER_GENERATED_DIR}/profiles)
    set(PROTO_FUZZER_RUNTIME_DIR ${PROTO_FUZZER_GENERATED_DIR}/runtime)
    set(PROTO_FUZZER_ANNOTATED_DESCRIPTOR
        ${PROTO_FUZZER_GENERATED_DIR}/annotated.desc)
    set(PROTO_FUZZER_AUTHORING_DESCRIPTOR
        ${PROTO_FUZZER_GENERATED_DIR}/authoring.desc)
    set(PROTO_FUZZER_RUNTIME_DESCRIPTOR
        ${PROTO_FUZZER_RUNTIME_DIR}/runtime.desc)
    set(GEN_PROTO ${PROTO_FUZZER_SCHEMA_DIR}/curl_fuzzer.proto)
    set(GEN_MANIFEST ${CMAKE_BINARY_DIR}/curl_fuzzer_option_manifest.inc)
    set(GEN_PB_CC ${CMAKE_BINARY_DIR}/curl_fuzzer.pb.cc)
    set(GEN_PB_H ${CMAKE_BINARY_DIR}/curl_fuzzer.pb.h)

    add_custom_command(
        OUTPUT ${PROTO_FUZZER_ANNOTATED_DESCRIPTOR}
        COMMAND ${CMAKE_COMMAND} -E make_directory
                ${PROTO_FUZZER_GENERATED_DIR}
        COMMAND ${GENERATOR_PROTOC}
                --proto_path=${CMAKE_SOURCE_DIR}/schemas
                --proto_path=${LPM_PB_INCLUDE}
                --include_imports
                --include_source_info
                --descriptor_set_out=${PROTO_FUZZER_ANNOTATED_DESCRIPTOR}
                ${CMAKE_SOURCE_DIR}/schemas/curl_fuzzer.proto
        DEPENDS ${CMAKE_SOURCE_DIR}/schemas/curl_fuzzer.proto
                ${CMAKE_SOURCE_DIR}/schemas/eligibility_options.proto
                ${GENERATOR_PROTOC}
                ${GENERATOR_PROTOC_DEP}
        COMMENT "Compiling annotated curl fuzzer schema"
        VERBATIM
    )

    set(PROTO_FUZZER_PROFILE_SLUGS
        compatibility
        fast_http
        deep_http
        fast_https
        https_h2
        fast_http2
        fast_http3
        h2_proxy
        proxy_transport
        resolver
        fast_websocket
        fast_secure_websocket
        fast_telnet
        fast_ftp
        fast_tftp
        fast_smtp
        fast_imap
        fast_pop3
        fast_mqtt
        fast_dict
        fast_gopher
        fast_file
        fast_ldap
        fast_rtsp
        fast_ipfs
        api
        multi
        timing)

    function(curl_generate_proto_profile _slug)
        set(_root ${PROTO_FUZZER_PROFILE_DIR}/${_slug})
        set(_descriptor ${_root}/${_slug}.desc)
        set(_report ${_root}/${_slug}.json)
        set(_schema ${_root}/generated/${_slug}/${_slug}.proto)
        set(_adapter ${_root}/generated/${_slug}/${_slug}_traits.h)
        set(_pb_cc ${_root}/generated/${_slug}/${_slug}.pb.cc)
        set(_pb_h ${_root}/generated/${_slug}/${_slug}.pb.h)
        set(_global_outputs)
        set(_global_arguments)
        if(_slug STREQUAL "compatibility")
            list(APPEND _global_outputs
                ${GEN_PROTO}
                ${GEN_MANIFEST}
                ${PROTO_FUZZER_AUTHORING_DESCRIPTOR}
                ${PROTO_FUZZER_RUNTIME_DESCRIPTOR}
                ${PROTO_FUZZER_RUNTIME_DIR}/curl_fuzzer.proto)
            list(APPEND _global_arguments
                --authoring-descriptor-out ${PROTO_FUZZER_AUTHORING_DESCRIPTOR}
                --authoring-schema-out-dir ${PROTO_FUZZER_SCHEMA_DIR}
                --runtime-descriptor-out ${PROTO_FUZZER_RUNTIME_DESCRIPTOR}
                --runtime-schema-out-dir ${PROTO_FUZZER_RUNTIME_DIR}
                --native-manifest-out ${GEN_MANIFEST})
        endif()
        add_custom_command(
            OUTPUT ${_descriptor} ${_report} ${_schema} ${_adapter}
                   ${_global_outputs}
            COMMAND ${CMAKE_COMMAND} -E make_directory ${_root}
            COMMAND ${CMAKE_COMMAND} -E env
                    PYTHONPATH=${CMAKE_SOURCE_DIR}/src
                    ${Python3_EXECUTABLE}
                    ${CMAKE_SOURCE_DIR}/src/curl_fuzzer_tools/schema_eligibility.py
                    --descriptor-set ${PROTO_FUZZER_ANNOTATED_DESCRIPTOR}
                    --curl-header ${CURL_HEADER}
                    --target-profile-header
                        ${CMAKE_SOURCE_DIR}/proto_fuzzer/target_profile.h
                    --profile ${_slug}
                    --projected-descriptor-out ${_descriptor}
                    --report-out ${_report}
                    --schema-out-dir ${_root}
                    --adapter-out ${_adapter}
                    ${_global_arguments}
            DEPENDS curl_external
                    ${PROTO_FUZZER_ANNOTATED_DESCRIPTOR}
                    ${CMAKE_SOURCE_DIR}/proto_fuzzer/target_profile.h
                    ${CMAKE_SOURCE_DIR}/src/curl_fuzzer_tools/generate_option_manifest.py
                    ${CMAKE_SOURCE_DIR}/src/curl_fuzzer_tools/schema_eligibility.py
            COMMENT "Generating restricted protobuf profile ${_slug}"
            VERBATIM)
        add_custom_target(curl_fuzzer_profile_${_slug}_generated
            DEPENDS ${_descriptor} ${_report} ${_schema} ${_adapter})

        add_custom_command(
            OUTPUT ${_pb_cc} ${_pb_h}
            COMMAND ${CMAKE_COMMAND} -E make_directory ${_root}
            COMMAND ${GENERATOR_PROTOC}
                    --descriptor_set_in=${_descriptor}
                    --cpp_out=${_root}
                    generated/${_slug}/${_slug}.proto
            DEPENDS ${_descriptor} ${GENERATOR_PROTOC}
                    ${GENERATOR_PROTOC_DEP}
            COMMENT "protoc restricted profile ${_slug}"
            VERBATIM)
        add_library(curl_fuzzer_profile_${_slug} OBJECT ${_pb_cc})
        target_compile_features(curl_fuzzer_profile_${_slug} PRIVATE cxx_std_17)
        target_compile_options(curl_fuzzer_profile_${_slug} PRIVATE ${COMMON_FLAGS})
        target_include_directories(curl_fuzzer_profile_${_slug} PRIVATE
            ${_root}
            ${LPM_PB_INCLUDE})
        add_dependencies(curl_fuzzer_profile_${_slug}
            curl_fuzzer_profile_${_slug}_generated
            libprotobuf_mutator_external)
    endfunction()

    foreach(_profile_slug IN LISTS PROTO_FUZZER_PROFILE_SLUGS)
        curl_generate_proto_profile(${_profile_slug})
    endforeach()

    add_custom_command(
        OUTPUT ${GEN_PB_CC} ${GEN_PB_H}
        COMMAND ${GENERATOR_PROTOC}
                --descriptor_set_in=${PROTO_FUZZER_RUNTIME_DESCRIPTOR}
                --cpp_out=${CMAKE_BINARY_DIR}
                curl_fuzzer.proto
        DEPENDS ${PROTO_FUZZER_RUNTIME_DESCRIPTOR}
                ${GENERATOR_PROTOC} ${GENERATOR_PROTOC_DEP}
        COMMENT "protoc internal curl fuzzer runtime schema"
        VERBATIM
    )
    add_custom_target(curl_fuzzer_proto_generated
        DEPENDS ${GEN_PB_CC} ${GEN_PB_H})

    # The runtime schema is identical in every fuzzer and test executable.
    add_library(curl_fuzzer_proto_schema OBJECT ${GEN_PB_CC})
    target_compile_features(curl_fuzzer_proto_schema PRIVATE cxx_std_17)
    target_compile_options(curl_fuzzer_proto_schema PRIVATE ${COMMON_FLAGS})
    target_include_directories(curl_fuzzer_proto_schema PRIVATE
        ${CMAKE_BINARY_DIR}
        ${LPM_PB_INCLUDE})
    add_dependencies(curl_fuzzer_proto_schema
        curl_fuzzer_proto_generated
        libprotobuf_mutator_external)

    # Write out a linker response file listing every .a the LPM install
    # produced — LPM's own libs (libprotobuf-mutator, libprotobuf-mutator-
    # libfuzzer) plus everything under its bundled protobuf (libprotobuf,
    # libutf8_validity, ~80 abseil libs). Everything goes inside one
    # --start-group/--end-group so we don't have to reason about the
    # transitive reference order across protobuf and libprotobuf-mutator.
    # We glob at build time from a -P script because these files don't exist
    # when CMake configures, and because the abseil component list would rot
    # every time protobuf's dep set moves.
    set(LPM_LINK_RSP ${CMAKE_BINARY_DIR}/lpm_protobuf_link.rsp)
    add_custom_command(
        OUTPUT ${LPM_LINK_RSP}
        COMMAND ${CMAKE_COMMAND}
                "-DLIBDIRS=${LPM_INSTALL_DIR}/lib;${LPM_PB_LIBDIR}"
                -DOUT=${LPM_LINK_RSP}
                -P ${CMAKE_SOURCE_DIR}/scripts/write_lpm_link_rsp.cmake
        DEPENDS libprotobuf_mutator_external
                ${CMAKE_SOURCE_DIR}/scripts/write_lpm_link_rsp.cmake
        COMMENT "Writing LPM protobuf link response file"
        VERBATIM
    )
    add_custom_target(lpm_link_rsp DEPENDS ${LPM_LINK_RSP})

    # The protocol runners, LPM adapter, and generated message are identical
    # for every structured target. Compile them once; each same-named thin
    # entrypoint calls the shared runtime directly with its explicit profile.
    # Keeping the call direct lets Introspector retain the full call tree after
    # LTO while avoiding target-specific compiler definitions.
    set(PROTO_FUZZER_TLS_SOURCES)
    if(TARGET openssl_external)
        list(APPEND PROTO_FUZZER_TLS_SOURCES
            proto_fuzzer/doh_https_rr_mock_server.cc
            proto_fuzzer/ftps_mock_server.cc
            proto_fuzzer/h2_origin_mock_server.cc
            proto_fuzzer/h2_proxy_mock_server.cc
            proto_fuzzer/imaps_mock_server.cc
            proto_fuzzer/ldaps_mock_server.cc
            proto_fuzzer/mqtts_mock_server.cc
            proto_fuzzer/pop3s_mock_server.cc
            proto_fuzzer/smtps_mock_server.cc
            proto_fuzzer/tls_mock_server.cc
            proto_fuzzer/tls_session_archive.cc
            proto_fuzzer/tls_session_replay.cc
            proto_fuzzer/tls_test_credential_cache.cc
            proto_fuzzer/tls_websocket_mock_server.cc)
    endif()
    add_library(curl_fuzzer_proto_runtime OBJECT
        proto_fuzzer/allocation_fault_injection.cc
        proto_fuzzer/api_lifecycle.cc
        proto_fuzzer/curl_global_lifecycle.cc
        proto_fuzzer/dict_mock_server.cc
        proto_fuzzer/fuzzer_main.cc
        proto_fuzzer/ftp_mock_server.cc
        proto_fuzzer/gopher_mock_server.cc
        proto_fuzzer/h2_cleartext_mock_server.cc
        proto_fuzzer/h2_plan.cc
        proto_fuzzer/happy_eyeballs_mock_server.cc
        proto_fuzzer/h2_runtime.cc
        proto_fuzzer/http_transport_mock_server.cc
        proto_fuzzer/imap_mock_server.cc
        proto_fuzzer/ipfs_url.cc
        proto_fuzzer/ldap_mock_server.cc
        proto_fuzzer/option_apply.cc
        proto_fuzzer/option_model.cc
        proto_fuzzer/pingpong_mock_server.cc
        proto_fuzzer/pop3_mock_server.cc
        proto_fuzzer/proxy_option_mock_server.cc
        proto_fuzzer/request_data.cc
        proto_fuzzer/rtsp_mock_server.cc
        proto_fuzzer/socks4_mock_server.cc
        proto_fuzzer/smtp_mock_server.cc
        proto_fuzzer/mock_server.cc
        proto_fuzzer/mock_server_base.cc
        proto_fuzzer/mqtt_mock_server.cc
        proto_fuzzer/multi_socket_driver.cc
        proto_fuzzer/multi_transfer_runner.cc
        proto_fuzzer/transfer_session.cc
        proto_fuzzer/target_policy.cc
        proto_fuzzer/telnet_mock_server.cc
        proto_fuzzer/telnet_scenario.cc
        proto_fuzzer/tftp_mock_server.cc
        ${PROTO_FUZZER_TLS_SOURCES}
        proto_fuzzer/websocket_mock_server.cc
        proto_fuzzer/ws_frame.cc
    )
    target_compile_features(curl_fuzzer_proto_runtime PRIVATE cxx_std_17)
    target_compile_options(curl_fuzzer_proto_runtime PRIVATE ${COMMON_FLAGS})
    target_include_directories(curl_fuzzer_proto_runtime PRIVATE
        ${CURL_INCLUDE_DIRS}
        ${CMAKE_BINARY_DIR}
        ${CMAKE_SOURCE_DIR}
        ${LPM_INSTALL_DIR}/include
        # LPM's installed headers do `#include "port/protobuf.h"` and
        # `#include "src/libfuzzer/libfuzzer_macro.h"`, so the include root
        # needs to reach inside the `libprotobuf-mutator/` subdirectory too.
        ${LPM_INSTALL_DIR}/include/libprotobuf-mutator
        ${LPM_PB_INCLUDE}
        ${NGHTTP2_INSTALL_DIR}/include
    )
    if(TARGET openssl_external)
        target_compile_definitions(curl_fuzzer_proto_runtime PRIVATE
            PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
        target_include_directories(curl_fuzzer_proto_runtime PRIVATE
            ${OPENSSL_INSTALL_DIR}/include)
    endif()
    add_dependencies(curl_fuzzer_proto_runtime
        ${FUZZ_DEPS}
        libprotobuf_mutator_external
        curl_fuzzer_proto_generated
        lpm_link_rsp
    )

    # Scenario orchestration is compiled separately from the protocol
    # implementation objects. The HTTP/3 lane can then select code that knows
    # about its QUIC peer without pulling nghttp3/OpenSSL server references into
    # every structured fuzzer executable.
    add_library(curl_fuzzer_proto_runner OBJECT
        proto_fuzzer/bounded_anonymous_input_file.cc
        proto_fuzzer/scenario_runner.cc)
    target_compile_features(curl_fuzzer_proto_runner PRIVATE cxx_std_17)
    target_compile_options(curl_fuzzer_proto_runner PRIVATE ${COMMON_FLAGS})
    target_include_directories(curl_fuzzer_proto_runner PRIVATE
        ${CURL_INCLUDE_DIRS}
        ${CMAKE_BINARY_DIR}
        ${CMAKE_SOURCE_DIR}
        ${LPM_PB_INCLUDE}
        ${NGHTTP2_INSTALL_DIR}/include)
    if(TARGET openssl_external)
        target_compile_definitions(curl_fuzzer_proto_runner PRIVATE
            PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
        target_include_directories(curl_fuzzer_proto_runner PRIVATE
            ${OPENSSL_INSTALL_DIR}/include)
    endif()
    add_dependencies(curl_fuzzer_proto_runner
        ${FUZZ_DEPS}
        curl_fuzzer_proto_generated
        libprotobuf_mutator_external)

    if(BUILD_HTTP3_VARIANT)
        add_library(curl_fuzzer_proto_http3_runner OBJECT
            proto_fuzzer/bounded_anonymous_input_file.cc
            proto_fuzzer/connect_udp_proxy_mock_server.cc
            proto_fuzzer/scenario_runner.cc
            proto_fuzzer/http3_mock_server.cc)
        target_compile_features(curl_fuzzer_proto_http3_runner PRIVATE
            cxx_std_17)
        target_compile_options(curl_fuzzer_proto_http3_runner PRIVATE
            ${COMMON_FLAGS})
        target_compile_definitions(curl_fuzzer_proto_http3_runner PRIVATE
            PROTO_FUZZER_HAS_TLS_MOCK_SERVER
            PROTO_FUZZER_HAS_HTTP3_MOCK_SERVER)
        target_include_directories(curl_fuzzer_proto_http3_runner PRIVATE
            ${CURL_HTTP3_INCLUDE_DIRS}
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
            ${NGHTTP2_INSTALL_DIR}/include)
        target_link_libraries(curl_fuzzer_proto_http3_runner PRIVATE
            curl_fuzzer::http3_dependencies)
        add_dependencies(curl_fuzzer_proto_http3_runner
            curl_http3_external
            ${CURL_HTTP3_DEPS}
            curl_fuzzer_proto_generated
            libprotobuf_mutator_external)
        if(NGTCP2_CONTRACT_SHIM_ACTIVE)
            add_ngtcp2_contract_surface_check(
                ngtcp2_contract_surface_check_peer
                "$<TARGET_OBJECTS:curl_fuzzer_proto_http3_runner>"
                curl_fuzzer_proto_http3_runner
                curl_client_http3)
        endif()
    endif()

    if(CURL_FUZZER_ANALYSIS_BUILD)
        target_compile_definitions(curl_fuzzer_proto_runtime PRIVATE
            PROTO_FUZZER_OBSERVE_STATE)
        target_compile_definitions(curl_fuzzer_proto_runner PRIVATE
            PROTO_FUZZER_OBSERVE_STATE)
        if(TARGET curl_fuzzer_proto_http3_runner)
            target_compile_definitions(curl_fuzzer_proto_http3_runner PRIVATE
                PROTO_FUZZER_OBSERVE_STATE)
        endif()
    endif()

    # Build one compatibility binary plus fixed protocol/cost lanes. Each
    # entrypoint binds its TargetProfile in ordinary C++, keeping build-system
    # wiring independent of mutation and execution behaviour.
    function(curl_add_proto_fuzzer _name)
        cmake_parse_arguments(PROTO "" "PROFILE;CLIENT;RUNNER"
            "INCLUDE_DIRS;DEPENDS" ${ARGN})
        if(PROTO_UNPARSED_ARGUMENTS)
            message(FATAL_ERROR
                "Unsupported arguments for ${_name}: ${PROTO_UNPARSED_ARGUMENTS}")
        endif()
        if(NOT PROTO_PROFILE)
            message(FATAL_ERROR "${_name} must select one generated PROFILE")
        endif()
        if(NOT TARGET curl_fuzzer_profile_${PROTO_PROFILE})
            message(FATAL_ERROR
                "${_name} selected unknown generated profile ${PROTO_PROFILE}")
        endif()
        set(_profile_root ${PROTO_FUZZER_PROFILE_DIR}/${PROTO_PROFILE})
        set(_curl_client curl_client_default)
        set(_curl_runner curl_fuzzer_proto_runner)
        set(_curl_target_deps ${FUZZ_DEPS})
        set(_curl_include_dirs ${CURL_INCLUDE_DIRS})
        if(PROTO_CLIENT)
            set(_curl_client ${PROTO_CLIENT})
        endif()
        if(PROTO_RUNNER)
            set(_curl_runner ${PROTO_RUNNER})
        endif()
        if(PROTO_DEPENDS)
            set(_curl_target_deps
                ${PROTO_DEPENDS}
                ${LIB_FUZZING_ENGINE_DEP})
        endif()
        if(PROTO_INCLUDE_DIRS)
            set(_curl_include_dirs ${PROTO_INCLUDE_DIRS})
        endif()
        add_executable(${_name}
            fuzzer_entrypoints/${_name}.cc
            $<TARGET_OBJECTS:curl_fuzzer_proto_runtime>
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
            $<TARGET_OBJECTS:${_curl_runner}>
            $<TARGET_OBJECTS:curl_fuzzer_profile_${PROTO_PROFILE}>
        )
        target_compile_features(${_name} PRIVATE cxx_std_17)
        target_compile_options(${_name} PRIVATE ${COMMON_FLAGS})
        target_include_directories(${_name} PRIVATE
            ${_curl_include_dirs}
            ${_profile_root}
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_INSTALL_DIR}/include
            ${LPM_INSTALL_DIR}/include/libprotobuf-mutator
            ${LPM_PB_INCLUDE}
        )
        target_link_libraries(${_name} PRIVATE
            ${_curl_client}
            ${LIB_FUZZING_ENGINE}
            # -Wl,@file: ld reads the response file and substitutes its
            # contents — the absolute paths to every .a from LPM's install +
            # its bundled protobuf/abseil, wrapped in one
            # --start-group/--end-group. This has to come AFTER our object
            # files in the final link line (so the archives see unresolved
            # symbols to pull in), which means it belongs in
            # target_link_libraries (LINK_LIBRARIES slot), not
            # target_link_options (LINK_FLAGS slot, which is pre-objects).
            # The -Wl, prefix is what keeps CMake from mangling "@file" into
            # "-l@file" (treating it as a library name).
            "-Wl,@${LPM_LINK_RSP}"
        )
        target_link_options(${_name} PRIVATE ${COMMON_LINK_OPTIONS})
        add_dependencies(${_name}
            ${_curl_target_deps}
            curl_fuzzer_proto_runtime
            ${_curl_runner}
            curl_fuzzer_profile_${PROTO_PROFILE}
            curl_fuzzer_profile_${PROTO_PROFILE}_generated
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_dependencies(fuzz ${_name})
    endfunction()

    # Preserve the original mixed target's execution behavior under its
    # original name, but with the new broad typed compatibility root. Its
    # pre-cutover corpus remains tied to the revision that produced it.
    curl_add_proto_fuzzer(curl_fuzzer_proto PROFILE compatibility)
    curl_add_proto_fuzzer(curl_fuzzer_proto_http PROFILE fast_http)
    curl_add_proto_fuzzer(curl_fuzzer_proto_http_deep PROFILE deep_http)
    curl_add_proto_fuzzer(curl_fuzzer_proto_http2 PROFILE fast_http2)
    curl_add_proto_fuzzer(curl_fuzzer_proto_https PROFILE fast_https)
    curl_add_proto_fuzzer(curl_fuzzer_proto_https_h2 PROFILE https_h2)
    curl_add_proto_fuzzer(curl_fuzzer_proto_socks4 PROFILE proxy_transport)
    curl_add_proto_fuzzer(curl_fuzzer_proto_resolver PROFILE resolver)
    target_sources(curl_fuzzer_proto_resolver PRIVATE
        proto_fuzzer/resolver_getaddrinfo_shim.cc)
    if(BUILD_GNUTLS_VARIANT)
        curl_add_proto_fuzzer(curl_fuzzer_proto_https_gnutls
            PROFILE fast_https
            CLIENT curl_proto_client_gnutls
            INCLUDE_DIRS ${CURL_GNUTLS_INCLUDE_DIRS}
            DEPENDS curl_gnutls_external ${CURL_GNUTLS_DEPS})
    endif()
    if(BUILD_MBEDTLS_VARIANT)
        curl_add_proto_fuzzer(curl_fuzzer_proto_https_mbedtls
            PROFILE fast_https
            CLIENT curl_proto_client_mbedtls
            INCLUDE_DIRS ${CURL_MBEDTLS_INCLUDE_DIRS}
            DEPENDS curl_mbedtls_external ${CURL_MBEDTLS_DEPS})
    endif()
    if(BUILD_HTTP3_VARIANT)
        curl_add_proto_fuzzer(curl_fuzzer_proto_http3
            PROFILE fast_http3
            CLIENT curl_client_http3
            RUNNER curl_fuzzer_proto_http3_runner
            INCLUDE_DIRS ${CURL_HTTP3_INCLUDE_DIRS}
            DEPENDS curl_http3_external ${CURL_HTTP3_DEPS})
    endif()
    curl_add_proto_fuzzer(curl_fuzzer_proto_h2_proxy PROFILE h2_proxy)
    curl_add_proto_fuzzer(curl_fuzzer_proto_ws PROFILE fast_websocket)
    curl_add_proto_fuzzer(curl_fuzzer_proto_wss
        PROFILE fast_secure_websocket)
    curl_add_proto_fuzzer(curl_fuzzer_proto_telnet PROFILE fast_telnet)
    curl_add_proto_fuzzer(curl_fuzzer_proto_ftp PROFILE fast_ftp)
    curl_add_proto_fuzzer(curl_fuzzer_proto_tftp PROFILE fast_tftp)
    curl_add_proto_fuzzer(curl_fuzzer_proto_smtp PROFILE fast_smtp)
    curl_add_proto_fuzzer(curl_fuzzer_proto_imap PROFILE fast_imap)
    curl_add_proto_fuzzer(curl_fuzzer_proto_pop3 PROFILE fast_pop3)
    curl_add_proto_fuzzer(curl_fuzzer_proto_mqtt PROFILE fast_mqtt)
    curl_add_proto_fuzzer(curl_fuzzer_proto_dict PROFILE fast_dict)
    curl_add_proto_fuzzer(curl_fuzzer_proto_gopher PROFILE fast_gopher)
    curl_add_proto_fuzzer(curl_fuzzer_proto_file PROFILE fast_file)
    curl_add_proto_fuzzer(curl_fuzzer_proto_ldap PROFILE fast_ldap)
    curl_add_proto_fuzzer(curl_fuzzer_proto_rtsp PROFILE fast_rtsp)
    curl_add_proto_fuzzer(curl_fuzzer_proto_ipfs PROFILE fast_ipfs)
    curl_add_proto_fuzzer(curl_fuzzer_proto_api PROFILE api)
    if(CURL_FUZZER_ANALYSIS_BUILD)
        # Keep deterministic compatibility probes in the existing API lane.
        # They run once from its initialization hook (or first-callback
        # fallback), so no ordinary fuzz iteration pays their cost.
        target_sources(curl_fuzzer_proto_api PRIVATE
            proto_fuzzer/api_coverage_probes.cc
            full_coverage/public_api.cc
            full_coverage/utility_api.cc
            full_coverage/dynamic_formatting.cc)
        target_compile_definitions(curl_fuzzer_proto_api PRIVATE
            PROTO_FUZZER_API_COVERAGE_PROBES
            BUILDING_LIBCURL
            DEBUGBUILD
            HAVE_CONFIG_H)
        target_include_directories(curl_fuzzer_proto_api BEFORE PRIVATE
            ${CURL_PRIVATE_INCLUDE_DIRS})
    endif()
    curl_add_proto_fuzzer(curl_fuzzer_proto_multi PROFILE multi)
    curl_add_proto_fuzzer(curl_fuzzer_proto_timing PROFILE timing)

    # Compile textproto seed scenarios into binary corpus entries. These are
    # derived artefacts — the textprotos in scenarios/ are the source of truth,
    # so outputs belong in the build tree rather than beside checked-in corpora.
    set(SCENARIO_SRC_DIR ${CMAKE_SOURCE_DIR}/scenarios/curl_fuzzer_proto)
    file(GLOB HTTP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/http/*.textproto)
    file(GLOB HTTP_DEEP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/http_deep/*.textproto)
    file(GLOB HTTPS_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/https/*.textproto)
    file(GLOB HTTPS_H2_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/https_h2/*.textproto)
    file(GLOB HTTP3_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/http3/*.textproto)
    file(GLOB H2_PROXY_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/h2_proxy/*.textproto)
    file(GLOB SOCKS4_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/socks4/*.textproto)
    file(GLOB RESOLVER_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/resolver/*.textproto)
    file(GLOB WS_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/ws/*.textproto)
    file(GLOB WSS_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/wss/*.textproto)
    file(GLOB TELNET_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/telnet/*.textproto)
    file(GLOB FTP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/ftp/*.textproto)
    file(GLOB TFTP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/tftp/*.textproto)
    file(GLOB SMTP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/smtp/*.textproto)
    file(GLOB IMAP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/imap/*.textproto)
    file(GLOB POP3_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/pop3/*.textproto)
    file(GLOB MQTT_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/mqtt/*.textproto)
    file(GLOB DICT_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/dict/*.textproto)
    file(GLOB GOPHER_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/gopher/*.textproto)
    file(GLOB FILE_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/file/*.textproto)
    file(GLOB LDAP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/ldap/*.textproto)
    file(GLOB RTSP_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/rtsp/*.textproto)
    file(GLOB IPFS_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/ipfs/*.textproto)
    file(GLOB API_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/api/*.textproto)
    file(GLOB MULTI_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/multi/*.textproto)
    file(GLOB_RECURSE TIMING_SCENARIO_TEXTPROTOS CONFIGURE_DEPENDS
         ${SCENARIO_SRC_DIR}/*backpressure*.textproto)

    # Backpressure seeds carry deliberately large uploads and make LPM spend a
    # disproportionate share of mutations copying those messages. Keep them in
    # the compatibility corpus and dedicated timing target. The deep HTTP lane
    # retains every other HTTP seed so coverage-rich behavior remains available
    # without imposing its mutation cost on the throughput-oriented lane.
    set(HTTP_COVERAGE_SCENARIO_TEXTPROTOS ${HTTP_SCENARIO_TEXTPROTOS})
    set(FAST_WS_SCENARIO_TEXTPROTOS ${WS_SCENARIO_TEXTPROTOS})
    list(FILTER HTTP_COVERAGE_SCENARIO_TEXTPROTOS
         EXCLUDE REGEX "backpressure")
    list(FILTER FAST_WS_SCENARIO_TEXTPROTOS EXCLUDE REGEX "backpressure")
    set(DEEP_HTTP_SCENARIO_TEXTPROTOS
        ${HTTP_COVERAGE_SCENARIO_TEXTPROTOS}
        ${HTTP_DEEP_SCENARIO_TEXTPROTOS})
    set(RAW_HTTP2_SCENARIO_TEXTPROTOS
        ${SCENARIO_SRC_DIR}/http/http2_control_frames.textproto
        ${SCENARIO_SRC_DIR}/http/http2_connect_flush.textproto
        ${SCENARIO_SRC_DIR}/http/http2_invalid_preface.textproto
        ${SCENARIO_SRC_DIR}/http/http2_prior_knowledge.textproto
        ${SCENARIO_SRC_DIR}/http/http2_truncated_headers_frame.textproto)
    list(LENGTH RAW_HTTP2_SCENARIO_TEXTPROTOS RAW_HTTP2_SCENARIO_COUNT)
    if(NOT RAW_HTTP2_SCENARIO_COUNT EQUAL 5)
        message(FATAL_ERROR
            "The raw HTTP/2 corpus must contain exactly 5 seed declarations")
    endif()
    foreach(raw_http2_textproto ${RAW_HTTP2_SCENARIO_TEXTPROTOS})
        if(NOT EXISTS "${raw_http2_textproto}")
            message(FATAL_ERROR
                "Raw HTTP/2 corpus seed does not exist: ${raw_http2_textproto}")
        endif()
    endforeach()
    set(HTTP2_SCENARIO_TEXTPROTOS
        ${HTTPS_H2_SCENARIO_TEXTPROTOS}
        ${RAW_HTTP2_SCENARIO_TEXTPROTOS})
    set(H2C_UPGRADE_SCENARIO_TEXTPROTO
        ${SCENARIO_SRC_DIR}/http/http2_upgrade.textproto)

    # Keep the fast seed population deliberately small and explicit. LPM's
    # seed choice materially affects executions per second even when the lane
    # postprocessor later removes deep-only fields, so an unconstrained glob
    # would quietly erode throughput whenever a coverage seed is added.
    set(FAST_HTTP_SCENARIO_TEXTPROTOS
        ${SCENARIO_SRC_DIR}/http/basic_get.textproto
        ${SCENARIO_SRC_DIR}/http/chunked_response.textproto
        ${SCENARIO_SRC_DIR}/http/http09_allowed.textproto
        ${H2C_UPGRADE_SCENARIO_TEXTPROTO}
        ${SCENARIO_SRC_DIR}/http/http_brotli_decode.textproto
        ${SCENARIO_SRC_DIR}/http/http_chunk_extensions_trailers.textproto
        ${SCENARIO_SRC_DIR}/http/http_conflicting_framing.textproto
        ${SCENARIO_SRC_DIR}/http/http_cookie_rejections.textproto
        ${SCENARIO_SRC_DIR}/http/http_custom_request_headers.textproto
        ${SCENARIO_SRC_DIR}/http/http_decoding_controls_conflicting_length.textproto
        ${SCENARIO_SRC_DIR}/http/http_deflate_raw_fallback.textproto
        ${SCENARIO_SRC_DIR}/http/http_deflate_zlib.textproto
        ${SCENARIO_SRC_DIR}/http/http_empty_host_header.textproto
        ${SCENARIO_SRC_DIR}/http/http_failonerror_418.textproto
        ${SCENARIO_SRC_DIR}/http/http_gzip_decode.textproto
        ${SCENARIO_SRC_DIR}/http/http_head_nobody.textproto
        ${SCENARIO_SRC_DIR}/http/http_interim_1xx.textproto
        # Allocation ordinals are target-specific, so keep this seed out of
        # the shared HTTP glob used by the compatibility, deep, and TLS lanes.
        ${SCENARIO_SRC_DIR}/http_fast/http_location_allocation_failure.textproto
        ${SCENARIO_SRC_DIR}/http/http_maxfilesize_reject.textproto
        ${SCENARIO_SRC_DIR}/http/http_range_206.textproto
        ${SCENARIO_SRC_DIR}/http/http_request_target_path_as_is.textproto
        ${SCENARIO_SRC_DIR}/http/http_resume_filetime_206.textproto
        ${SCENARIO_SRC_DIR}/http/http_small_receive_buffer.textproto
        ${SCENARIO_SRC_DIR}/http/http_truncated_chunk.textproto
        ${SCENARIO_SRC_DIR}/http/http_unsupported_content_encoding.textproto
        ${SCENARIO_SRC_DIR}/http/http_zstd_decode.textproto
        ${SCENARIO_SRC_DIR}/http/url_authority_ipv6_zone.textproto
        ${SCENARIO_SRC_DIR}/http/url_disallow_userinfo.textproto
        ${SCENARIO_SRC_DIR}/http/url_idn_percent_edges.textproto
        ${SCENARIO_SRC_DIR}/http/url_malformed_authority.textproto
    )
    list(LENGTH FAST_HTTP_SCENARIO_TEXTPROTOS FAST_HTTP_SCENARIO_COUNT)
    if(NOT FAST_HTTP_SCENARIO_COUNT EQUAL 30)
        message(FATAL_ERROR
            "The fast HTTP corpus must contain exactly 30 seed declarations")
    endif()
    foreach(raw_http2_textproto ${RAW_HTTP2_SCENARIO_TEXTPROTOS})
        list(FIND FAST_HTTP_SCENARIO_TEXTPROTOS
            "${raw_http2_textproto}" raw_http2_fast_index)
        if(NOT raw_http2_fast_index EQUAL -1)
            message(FATAL_ERROR
                "Prior-knowledge HTTP/2 seed leaked into fast HTTP: ${raw_http2_textproto}")
        endif()
    endforeach()
    list(FIND FAST_HTTP_SCENARIO_TEXTPROTOS
        "${H2C_UPGRADE_SCENARIO_TEXTPROTO}" h2c_fast_index)
    if(h2c_fast_index EQUAL -1)
        message(FATAL_ERROR
            "The fast HTTP corpus must contain the h2c upgrade seed")
    endif()
    list(FIND HTTP2_SCENARIO_TEXTPROTOS
        "${H2C_UPGRADE_SCENARIO_TEXTPROTO}" h2c_http2_index)
    if(NOT h2c_http2_index EQUAL -1)
        message(FATAL_ERROR
            "The prior-knowledge HTTP/2 corpus must not contain the h2c upgrade seed")
    endif()
    foreach(fast_http_textproto ${FAST_HTTP_SCENARIO_TEXTPROTOS})
        if(NOT EXISTS "${fast_http_textproto}")
            message(FATAL_ERROR
                "Fast HTTP corpus seed does not exist: ${fast_http_textproto}")
        endif()
    endforeach()

    # Emit a flat, target-specific corpus. Keeping the generated directories
    # distinct ensures packaging and coverage replay never feed WS-only seeds
    # to HTTP or ordinary seeds to the intentionally slow timing lane.
    set(PROTO_CORPUS_MANIFEST_DIR ${CMAKE_BINARY_DIR}/corpus_manifests)
    file(MAKE_DIRECTORY ${PROTO_CORPUS_MANIFEST_DIR})
    function(add_proto_fuzzer_corpus _corpus_target _output_name)
        set(scenario_out_dir
            ${CMAKE_BINARY_DIR}/generated_corpora/${_output_name})
        file(MAKE_DIRECTORY ${scenario_out_dir})
        set(scenario_binaries)
        set(seed_manifest "")
        foreach(textproto ${ARGN})
            get_filename_component(name ${textproto} NAME_WE)
            set(out ${scenario_out_dir}/${name}.scenario)
            add_custom_command(
                OUTPUT ${out}
                COMMAND ${CMAKE_COMMAND} -E make_directory ${scenario_out_dir}
                COMMAND ${CMAKE_SOURCE_DIR}/scripts/encode_scenario.sh
                        ${GENERATOR_PROTOC}
                        ${PROTO_FUZZER_SCHEMA_DIR}
                        ${GEN_PROTO}
                        ${textproto}
                        ${out}
                DEPENDS ${textproto} ${GEN_PROTO} ${GENERATOR_PROTOC}
                        ${GENERATOR_PROTOC_DEP}
                        ${CMAKE_SOURCE_DIR}/scripts/encode_scenario.sh
                COMMENT "Encoding ${name}.textproto for ${_output_name}"
                VERBATIM
            )
            list(APPEND scenario_binaries ${out})
            string(APPEND seed_manifest "${name}.scenario\n")
        endforeach()

        # Remove obsolete derived entries at configure time. Packaging still
        # consumes the exact allowlist below as a second line of defence, but
        # local replay and source-coverage tools walk this directory directly;
        # retaining a renamed seed there would silently inflate their results.
        file(GLOB previous_scenario_binaries "${scenario_out_dir}/*.scenario")
        foreach(previous_scenario ${previous_scenario_binaries})
            list(FIND scenario_binaries "${previous_scenario}" retained_index)
            if(retained_index EQUAL -1)
                file(REMOVE "${previous_scenario}")
            endif()
        endforeach()

        # create_zip.sh consumes this exact allowlist rather than archiving the
        # whole generated directory. This also guards packaging if an external
        # process writes an unrelated file after CMake has configured.
        # Keep both the allowlist and its generated inputs in the build tree so
        # a container build cannot leave root-owned artefacts that break later
        # host builds or masquerade as checked-in corpus entries.
        # Keep the allowlist outside the corpus directory: standalone runners
        # recursively treat every file below that directory as a fuzz input.
        file(WRITE ${PROTO_CORPUS_MANIFEST_DIR}/${_output_name}.seed_manifest
             "${seed_manifest}")
        add_custom_target(${_corpus_target} DEPENDS ${scenario_binaries})
    endfunction()

    add_proto_fuzzer_corpus(curl_fuzzer_proto_corpus
        curl_fuzzer_proto
        ${HTTP_SCENARIO_TEXTPROTOS} ${HTTPS_SCENARIO_TEXTPROTOS}
        ${WS_SCENARIO_TEXTPROTOS} ${WSS_SCENARIO_TEXTPROTOS}
        ${TELNET_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_http_corpus
        curl_fuzzer_proto_http ${FAST_HTTP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_http_deep_corpus
        curl_fuzzer_proto_http_deep ${DEEP_HTTP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_http2_corpus
        curl_fuzzer_proto_http2 ${HTTP2_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_https_corpus
        curl_fuzzer_proto_https
        ${HTTP_COVERAGE_SCENARIO_TEXTPROTOS}
        ${HTTPS_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_https_h2_corpus
        curl_fuzzer_proto_https_h2 ${HTTPS_H2_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_http3_corpus
        curl_fuzzer_proto_http3 ${HTTP3_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_h2_proxy_corpus
        curl_fuzzer_proto_h2_proxy ${H2_PROXY_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_socks4_corpus
        curl_fuzzer_proto_socks4 ${SOCKS4_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_resolver_corpus
        curl_fuzzer_proto_resolver ${RESOLVER_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_ws_corpus
        curl_fuzzer_proto_ws ${FAST_WS_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_wss_corpus
        curl_fuzzer_proto_wss
        ${FAST_WS_SCENARIO_TEXTPROTOS} ${WSS_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_telnet_corpus
        curl_fuzzer_proto_telnet ${TELNET_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_ftp_corpus
        curl_fuzzer_proto_ftp ${FTP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_tftp_corpus
        curl_fuzzer_proto_tftp ${TFTP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_smtp_corpus
        curl_fuzzer_proto_smtp ${SMTP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_imap_corpus
        curl_fuzzer_proto_imap ${IMAP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_pop3_corpus
        curl_fuzzer_proto_pop3 ${POP3_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_mqtt_corpus
        curl_fuzzer_proto_mqtt ${MQTT_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_dict_corpus
        curl_fuzzer_proto_dict ${DICT_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_gopher_corpus
        curl_fuzzer_proto_gopher ${GOPHER_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_file_corpus
        curl_fuzzer_proto_file ${FILE_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_ldap_corpus
        curl_fuzzer_proto_ldap ${LDAP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_rtsp_corpus
        curl_fuzzer_proto_rtsp ${RTSP_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_ipfs_corpus
        curl_fuzzer_proto_ipfs ${IPFS_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_api_corpus
        curl_fuzzer_proto_api ${API_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_multi_corpus
        curl_fuzzer_proto_multi ${MULTI_SCENARIO_TEXTPROTOS})
    add_proto_fuzzer_corpus(curl_fuzzer_proto_timing_corpus
        curl_fuzzer_proto_timing ${TIMING_SCENARIO_TEXTPROTOS})
    add_dependencies(curl_fuzzer_proto curl_fuzzer_proto_corpus)
    add_dependencies(curl_fuzzer_proto_http curl_fuzzer_proto_http_corpus)
    add_dependencies(curl_fuzzer_proto_http_deep
        curl_fuzzer_proto_http_deep_corpus)
    add_dependencies(curl_fuzzer_proto_http2
        curl_fuzzer_proto_http2_corpus)
    add_dependencies(curl_fuzzer_proto_https curl_fuzzer_proto_https_corpus)
    add_dependencies(curl_fuzzer_proto_https_h2
        curl_fuzzer_proto_https_h2_corpus)
    if(BUILD_GNUTLS_VARIANT)
        add_dependencies(curl_fuzzer_proto_https_gnutls
            curl_fuzzer_proto_https_corpus)
    endif()
    if(BUILD_MBEDTLS_VARIANT)
        add_dependencies(curl_fuzzer_proto_https_mbedtls
            curl_fuzzer_proto_https_corpus)
    endif()
    if(BUILD_HTTP3_VARIANT)
        add_dependencies(curl_fuzzer_proto_http3
            curl_fuzzer_proto_http3_corpus)
    endif()
    add_dependencies(curl_fuzzer_proto_h2_proxy
        curl_fuzzer_proto_h2_proxy_corpus)
    add_dependencies(curl_fuzzer_proto_socks4
        curl_fuzzer_proto_socks4_corpus)
    add_dependencies(curl_fuzzer_proto_resolver
        curl_fuzzer_proto_resolver_corpus)
    add_dependencies(curl_fuzzer_proto_ws curl_fuzzer_proto_ws_corpus)
    add_dependencies(curl_fuzzer_proto_wss curl_fuzzer_proto_wss_corpus)
    add_dependencies(curl_fuzzer_proto_telnet
        curl_fuzzer_proto_telnet_corpus)
    add_dependencies(curl_fuzzer_proto_ftp curl_fuzzer_proto_ftp_corpus)
    add_dependencies(curl_fuzzer_proto_tftp curl_fuzzer_proto_tftp_corpus)
    add_dependencies(curl_fuzzer_proto_smtp curl_fuzzer_proto_smtp_corpus)
    add_dependencies(curl_fuzzer_proto_imap curl_fuzzer_proto_imap_corpus)
    add_dependencies(curl_fuzzer_proto_pop3 curl_fuzzer_proto_pop3_corpus)
    add_dependencies(curl_fuzzer_proto_mqtt curl_fuzzer_proto_mqtt_corpus)
    add_dependencies(curl_fuzzer_proto_dict curl_fuzzer_proto_dict_corpus)
    add_dependencies(curl_fuzzer_proto_gopher curl_fuzzer_proto_gopher_corpus)
    add_dependencies(curl_fuzzer_proto_file curl_fuzzer_proto_file_corpus)
    add_dependencies(curl_fuzzer_proto_ldap curl_fuzzer_proto_ldap_corpus)
    add_dependencies(curl_fuzzer_proto_rtsp curl_fuzzer_proto_rtsp_corpus)
    add_dependencies(curl_fuzzer_proto_ipfs curl_fuzzer_proto_ipfs_corpus)
    add_dependencies(curl_fuzzer_proto_api curl_fuzzer_proto_api_corpus)
    add_dependencies(curl_fuzzer_proto_multi curl_fuzzer_proto_multi_corpus)
    add_dependencies(curl_fuzzer_proto_timing curl_fuzzer_proto_timing_corpus)

    # Assert the production normalization, runner branch, and checked-in seed
    # reach the exact curl queue callbacks that motivated this scenario. Keep
    # the smaller standalone lifecycle executable above as a fast public-API
    # cleanup check, but do not let its reimplementation stand in for the
    # production target's coverage contract.
    if(BUILD_TESTING AND ENABLE_COVERAGE)
        find_program(RESOLVER_COVERAGE_PYTHON NAMES python3 REQUIRED)
        find_program(RESOLVER_COVERAGE_LLVM_PROFDATA
            NAMES llvm-profdata REQUIRED)
        find_program(RESOLVER_COVERAGE_LLVM_COV NAMES llvm-cov REQUIRED)
        ExternalProject_Get_Property(curl_external SOURCE_DIR)
        set(RESOLVER_COVERAGE_CURL_SOURCE_DIR ${SOURCE_DIR})
        unset(SOURCE_DIR)
        set(RESOLVER_QUEUED_CANCEL_SEED
            ${CMAKE_BINARY_DIR}/generated_corpora/curl_fuzzer_proto_resolver/threaded_queued_cancel.scenario)
        add_test(NAME resolver_queued_cancel_coverage_test
            COMMAND ${RESOLVER_COVERAGE_PYTHON}
                ${CMAKE_SOURCE_DIR}/tests/check_resolver_queued_cancel_coverage.py
                --binary $<TARGET_FILE:curl_fuzzer_proto_resolver>
                --seed ${RESOLVER_QUEUED_CANCEL_SEED}
                --llvm-profdata ${RESOLVER_COVERAGE_LLVM_PROFDATA}
                --llvm-cov ${RESOLVER_COVERAGE_LLVM_COV}
                --curl-source ${RESOLVER_COVERAGE_CURL_SOURCE_DIR})
        set_tests_properties(resolver_queued_cancel_coverage_test
            PROPERTIES TIMEOUT 30)
        add_dependencies(fuzzer_unit_tests curl_fuzzer_proto_resolver)
    endif()

    # Policy tests need only the generated message and protobuf runtime. Keep
    # them separate from the full harness object library so CTest can validate
    # normalization without linking curl or running a fuzzing engine.
    if(BUILD_TESTING)
        # These sources use public curl APIs and no test-specific definitions.
        # Separate object libraries let each test select only its dependencies.
        set(PROTO_FUZZER_TEST_SUPPORT_SOURCES
            proto_fuzzer/mock_server.cc
            proto_fuzzer/mock_server_base.cc
            proto_fuzzer/multi_socket_driver.cc
            proto_fuzzer/option_apply.cc
            proto_fuzzer/option_model.cc
            proto_fuzzer/pingpong_mock_server.cc
            proto_fuzzer/request_data.cc
            proto_fuzzer/ws_frame.cc)
        foreach(_source IN LISTS PROTO_FUZZER_TEST_SUPPORT_SOURCES)
            get_filename_component(_name ${_source} NAME_WE)
            add_library(curl_fuzzer_test_${_name} OBJECT ${_source})
            target_compile_features(curl_fuzzer_test_${_name} PRIVATE cxx_std_17)
            target_compile_options(curl_fuzzer_test_${_name} PRIVATE
                ${COMMON_FLAGS})
            target_include_directories(curl_fuzzer_test_${_name} PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE})
            add_dependencies(curl_fuzzer_test_${_name}
                curl_external
                curl_fuzzer_proto_generated
                libprotobuf_mutator_external)
        endforeach()

        add_executable(target_policy_test
            tests/target_policy_test.cc
            proto_fuzzer/target_policy.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            proto_fuzzer/telnet_scenario.cc
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(target_policy_test PRIVATE cxx_std_17)
        target_compile_options(target_policy_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(target_policy_test PRIVATE
            ${CURL_INSTALL_DIR}/include
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
        )
        target_link_libraries(target_policy_test PRIVATE
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(target_policy_test PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(target_policy_test
            curl_fuzzer_proto_generated
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME target_policy_test COMMAND target_policy_test)
        add_dependencies(fuzzer_unit_tests target_policy_test)

        # Exercise the same lower/normalize/lift and mutation-cache bridge used
        # by the live generated profile roots. Identity and connection-only
        # traits isolate the bridge mechanics from any one generated schema.
        add_executable(profile_fuzzer_test
            tests/profile_fuzzer_test.cc
            proto_fuzzer/target_policy.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            proto_fuzzer/telnet_scenario.cc
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(profile_fuzzer_test PRIVATE cxx_std_17)
        target_compile_options(profile_fuzzer_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(profile_fuzzer_test PRIVATE
            ${CURL_INSTALL_DIR}/include
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_INSTALL_DIR}/include
            ${LPM_INSTALL_DIR}/include/libprotobuf-mutator
            ${LPM_PB_INCLUDE}
        )
        target_link_libraries(profile_fuzzer_test PRIVATE
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(profile_fuzzer_test PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(profile_fuzzer_test
            curl_fuzzer_proto_generated
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME profile_fuzzer_test COMMAND profile_fuzzer_test)
        add_dependencies(fuzzer_unit_tests profile_fuzzer_test)

        # This test links the real public MIME/header/callback APIs so
        # ownership, allocation budgets, and upload replay are checked under
        # the same sanitizers as curl.
        # Keeping it separate from the full runner avoids introducing mock
        # socket timing into a resource-lifetime unit test.
        add_executable(request_data_test
            tests/request_data_test.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(request_data_test PRIVATE cxx_std_17)
        target_compile_options(request_data_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(request_data_test PRIVATE
            ${CURL_INCLUDE_DIRS}
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
        )
        target_link_libraries(request_data_test PRIVATE
            ${CURL_LIB_DIR}/libcurl.a
            ${CURL_STATIC_DEPENDENCY_LIBS}
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(request_data_test PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(request_data_test
            ${FUZZ_DEPS}
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME request_data_test COMMAND request_data_test)
        add_dependencies(fuzzer_unit_tests request_data_test)

        add_executable(h2_plan_test
            tests/h2_plan_test.cc
            proto_fuzzer/h2_plan.cc
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(h2_plan_test PRIVATE cxx_std_17)
        target_compile_options(h2_plan_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(h2_plan_test PRIVATE
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
            ${NGHTTP2_INSTALL_DIR}/include
        )
        target_link_libraries(h2_plan_test PRIVATE
            ${NGHTTP2_STATIC_LIB}
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(h2_plan_test PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(h2_plan_test
            nghttp2_external
            curl_fuzzer_proto_generated
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME h2_plan_test COMMAND h2_plan_test)
        add_dependencies(fuzzer_unit_tests h2_plan_test)

        add_executable(h2_cleartext_mock_server_test
            tests/h2_cleartext_mock_server_test.cc
            proto_fuzzer/h2_cleartext_mock_server.cc
            proto_fuzzer/h2_plan.cc
            proto_fuzzer/h2_runtime.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
            $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
            $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(h2_cleartext_mock_server_test PRIVATE cxx_std_17)
        target_compile_options(h2_cleartext_mock_server_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(h2_cleartext_mock_server_test PRIVATE
            ${CURL_INCLUDE_DIRS}
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
            ${NGHTTP2_INSTALL_DIR}/include
        )
        target_link_libraries(h2_cleartext_mock_server_test PRIVATE
            ${CURL_LIB_DIR}/libcurl.a
            ${CURL_STATIC_DEPENDENCY_LIBS}
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(h2_cleartext_mock_server_test PRIVATE ${COVERAGE_LINK_FLAGS})
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
           CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
            target_compile_definitions(h2_cleartext_mock_server_test PRIVATE
                PROTO_FUZZER_WRAP_MULTI_GET_HANDLES)
            target_link_options(h2_cleartext_mock_server_test PRIVATE
                "LINKER:--wrap=curl_multi_get_handles")
        endif()
        add_dependencies(h2_cleartext_mock_server_test
            ${FUZZ_DEPS}
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME h2_cleartext_mock_server_test COMMAND h2_cleartext_mock_server_test)
        set_tests_properties(h2_cleartext_mock_server_test PROPERTIES TIMEOUT 5)
        add_dependencies(fuzzer_unit_tests h2_cleartext_mock_server_test)

        # Exercise the real socketpair implementation without involving DNS or
        # wall-clock waits. This catches script-order, connection-budget, and
        # old-peer lifetime regressions at the callback boundary where they
        # would otherwise look like ordinary curl transfer failures.
        set(MOCK_SERVER_TEST_SOURCES
            tests/mock_server_test.cc
            proto_fuzzer/allocation_fault_injection.cc
            proto_fuzzer/bounded_anonymous_input_file.cc
            proto_fuzzer/api_lifecycle.cc
            proto_fuzzer/curl_global_lifecycle.cc
            proto_fuzzer/h2_plan.cc
            proto_fuzzer/h2_runtime.cc
            proto_fuzzer/ftp_mock_server.cc
            proto_fuzzer/happy_eyeballs_mock_server.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
            $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
            proto_fuzzer/multi_transfer_runner.cc
            proto_fuzzer/transfer_session.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            $<TARGET_OBJECTS:curl_fuzzer_test_pingpong_mock_server>
            $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
            proto_fuzzer/smtp_mock_server.cc
            proto_fuzzer/imap_mock_server.cc
            proto_fuzzer/ipfs_url.cc
            proto_fuzzer/pop3_mock_server.cc
            proto_fuzzer/mqtt_mock_server.cc
            proto_fuzzer/ldap_mock_server.cc
            proto_fuzzer/target_policy.cc
            proto_fuzzer/telnet_mock_server.cc
            proto_fuzzer/telnet_scenario.cc
            ${PROTO_FUZZER_TLS_SOURCES}
            proto_fuzzer/websocket_mock_server.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
            $<TARGET_OBJECTS:curl_fuzzer_profile_api>
            $<TARGET_OBJECTS:curl_fuzzer_profile_compatibility>
            $<TARGET_OBJECTS:curl_fuzzer_profile_deep_http>
            $<TARGET_OBJECTS:curl_fuzzer_profile_fast_http>
            $<TARGET_OBJECTS:curl_fuzzer_profile_fast_https>
            $<TARGET_OBJECTS:curl_fuzzer_profile_h2_proxy>
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )

        function(curl_add_mock_server_test _name _curl_client)
            cmake_parse_arguments(MOCK "" "" "DEFINITIONS" ${ARGN})
            add_executable(${_name} ${MOCK_SERVER_TEST_SOURCES})
            target_compile_features(${_name} PRIVATE cxx_std_17)
            target_compile_options(${_name} PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(${_name} PRIVATE
                PROTO_FUZZER_SCENARIO_DIR="${SCENARIO_SRC_DIR}")
            target_include_directories(${_name} PRIVATE
                ${CMAKE_BINARY_DIR}
                ${PROTO_FUZZER_PROFILE_DIR}/api
                ${PROTO_FUZZER_PROFILE_DIR}/compatibility
                ${PROTO_FUZZER_PROFILE_DIR}/deep_http
                ${PROTO_FUZZER_PROFILE_DIR}/fast_http
                ${PROTO_FUZZER_PROFILE_DIR}/fast_https
                ${PROTO_FUZZER_PROFILE_DIR}/h2_proxy
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${NGHTTP2_INSTALL_DIR}/include)
            if(TARGET openssl_external)
                target_compile_definitions(${_name} PRIVATE
                    PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
                target_include_directories(${_name} PRIVATE
                    ${OPENSSL_INSTALL_DIR}/include)
            endif()
            if(MOCK_DEFINITIONS)
                target_compile_definitions(${_name} PRIVATE
                    ${MOCK_DEFINITIONS})
            endif()
            target_link_libraries(${_name} PRIVATE
                ${_curl_client}
                "-Wl,@${LPM_LINK_RSP}")
            target_link_options(${_name} PRIVATE ${COVERAGE_LINK_FLAGS})
            add_dependencies(${_name}
                ${_curl_client}
                curl_fuzzer_profile_api
                curl_fuzzer_profile_compatibility
                curl_fuzzer_profile_deep_http
                curl_fuzzer_profile_fast_http
                curl_fuzzer_profile_fast_https
                curl_fuzzer_profile_h2_proxy
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME ${_name} COMMAND ${_name})
            set_tests_properties(${_name} PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests ${_name})
        endfunction()

        curl_add_mock_server_test(mock_server_test curl_client_default
            DEFINITIONS
                CURL_FUZZER_HAS_HTTPSIG
                CURL_FUZZER_HAS_CERTINFO_ALL_KEY_TYPES
                CURL_FUZZER_HAS_ECH)
        target_sources(mock_server_test PRIVATE
            proto_fuzzer/api_coverage_probes.cc
            full_coverage/public_api.cc
            full_coverage/utility_api.cc
            full_coverage/dynamic_formatting.cc)
        target_compile_definitions(mock_server_test PRIVATE
            PROTO_FUZZER_API_COVERAGE_PROBES
            BUILDING_LIBCURL
            DEBUGBUILD
            HAVE_CONFIG_H)
        target_include_directories(mock_server_test BEFORE PRIVATE
            ${CURL_PRIVATE_INCLUDE_DIRS})
        if(BUILD_GNUTLS_VARIANT)
            curl_add_mock_server_test(mock_server_gnutls_test
                curl_proto_client_gnutls
                DEFINITIONS
                    CURL_FUZZER_EXPECT_GNUTLS
                    CURL_FUZZER_HAS_HTTPSIG
                    CURL_FUZZER_HAS_CERTINFO_ALL_KEY_TYPES)
        endif()
        if(BUILD_MBEDTLS_VARIANT)
            curl_add_mock_server_test(mock_server_mbedtls_test
                curl_proto_client_mbedtls
                DEFINITIONS CURL_FUZZER_EXPECT_MBEDTLS)
        endif()

        if(TARGET openssl_external)
            add_executable(tls_test_credential_cache_test
                tests/tls_test_credential_cache_test.cc
                proto_fuzzer/tls_test_credential_cache.cc)
            target_compile_features(tls_test_credential_cache_test PRIVATE
                cxx_std_17)
            target_compile_options(tls_test_credential_cache_test PRIVATE
                ${COMMON_FLAGS})
            target_include_directories(tls_test_credential_cache_test PRIVATE
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(tls_test_credential_cache_test PRIVATE
                ${OPENSSL_STATIC_LIB}
                ${ZLIB_STATIC_LIB}
                ${CMAKE_DL_LIBS}
                pthread)
            target_link_options(tls_test_credential_cache_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(tls_test_credential_cache_test
                openssl_external
                zlib_external
                curl_fuzzer_proto_generated)
            add_test(NAME tls_test_credential_cache_test
                COMMAND tls_test_credential_cache_test)
            set_tests_properties(tls_test_credential_cache_test PROPERTIES
                TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests
                tls_test_credential_cache_test)

            # Keep the fixed H2-origin callback/reuse assertions independent
            # of the broad mock-server matrix. The production lane uses the
            # default curl build and the OpenSSL-backed in-process TLS peer.
            add_executable(h2_origin_mock_server_test
                tests/h2_origin_mock_server_test.cc
                proto_fuzzer/h2_plan.cc
                proto_fuzzer/h2_runtime.cc
                proto_fuzzer/h2_origin_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
            )
            target_compile_features(h2_origin_mock_server_test PRIVATE
                cxx_std_17)
            target_compile_options(h2_origin_mock_server_test PRIVATE
                ${COMMON_FLAGS})
            target_compile_definitions(h2_origin_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(h2_origin_mock_server_test PRIVATE
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include
                ${NGHTTP2_INSTALL_DIR}/include
                ${CURL_INCLUDE_DIRS}
            )
            target_link_libraries(h2_origin_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m
            )
            target_link_options(h2_origin_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(h2_origin_mock_server_test
                ${FUZZ_DEPS}
                libprotobuf_mutator_external
                lpm_link_rsp
            )
            add_test(NAME h2_origin_mock_server_test
                COMMAND h2_origin_mock_server_test)
            set_tests_properties(h2_origin_mock_server_test PROPERTIES
                TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests h2_origin_mock_server_test)
        endif()

        # Keep concurrent scheduling checks independent of the TLS and
        # protocol integrations in mock_server_test. This focused executable
        # validates shared-multi ownership and completion accounting using
        # only the plaintext socketpair peer.
        add_executable(multi_transfer_runner_test
            tests/multi_transfer_runner_test.cc
            proto_fuzzer/api_lifecycle.cc
            proto_fuzzer/bounded_anonymous_input_file.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
            $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
            $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
            proto_fuzzer/multi_transfer_runner.cc
            proto_fuzzer/transfer_session.cc
            $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
            $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
            $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
            $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
            $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
        )
        target_compile_features(multi_transfer_runner_test PRIVATE cxx_std_17)
        target_compile_options(multi_transfer_runner_test PRIVATE ${COMMON_FLAGS})
        target_include_directories(multi_transfer_runner_test PRIVATE
            ${CURL_INCLUDE_DIRS}
            ${CMAKE_BINARY_DIR}
            ${CMAKE_SOURCE_DIR}
            ${LPM_PB_INCLUDE}
        )
        target_link_libraries(multi_transfer_runner_test PRIVATE
            ${CURL_LIB_DIR}/libcurl.a
            ${CURL_STATIC_DEPENDENCY_LIBS}
            "-Wl,@${LPM_LINK_RSP}"
            pthread
            m
        )
        target_link_options(multi_transfer_runner_test PRIVATE ${COVERAGE_LINK_FLAGS})
        add_dependencies(multi_transfer_runner_test
            ${FUZZ_DEPS}
            libprotobuf_mutator_external
            lpm_link_rsp
        )
        add_test(NAME multi_transfer_runner_test COMMAND multi_transfer_runner_test)
        set_tests_properties(multi_transfer_runner_test PROPERTIES TIMEOUT 5)
        add_dependencies(fuzzer_unit_tests multi_transfer_runner_test)

        # Protocol peers that need multi-socket coordination have focused
        # executable tests. Keeping them outside mock_server_test makes their
        # real FTP/TFTP transfers independently attributable and keeps the
        # generic stream-mock test from becoming a protocol integration suite.
        function(curl_add_proto_peer_test _name _test_source _peer_source)
            add_executable(${_name}
                ${_test_source}
                ${_peer_source}
                ${ARGN}
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_pingpong_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>
            )
            target_compile_features(${_name} PRIVATE cxx_std_17)
            target_compile_options(${_name} PRIVATE ${COMMON_FLAGS})
            target_include_directories(${_name} PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
            )
            target_link_libraries(${_name} PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m
            )
            target_link_options(${_name} PRIVATE ${COVERAGE_LINK_FLAGS})
            add_dependencies(${_name}
                ${FUZZ_DEPS}
                libprotobuf_mutator_external
                lpm_link_rsp
            )
            add_test(NAME ${_name} COMMAND ${_name})
            set_tests_properties(${_name} PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests ${_name})
        endfunction()

        curl_add_proto_peer_test(tftp_mock_server_test
            tests/tftp_mock_server_test.cc
            proto_fuzzer/tftp_mock_server.cc)
        curl_add_proto_peer_test(ftp_mock_server_test
            tests/ftp_mock_server_test.cc
            proto_fuzzer/ftp_mock_server.cc
            proto_fuzzer/allocation_fault_injection.cc)
        target_sources(ftp_mock_server_test PRIVATE
            $<TARGET_OBJECTS:curl_fuzzer_profile_compatibility>
            $<TARGET_OBJECTS:curl_fuzzer_profile_fast_ftp>)
        target_include_directories(ftp_mock_server_test PRIVATE
            ${PROTO_FUZZER_PROFILE_DIR}/compatibility
            ${PROTO_FUZZER_PROFILE_DIR}/fast_ftp)
        add_dependencies(ftp_mock_server_test
            curl_fuzzer_profile_compatibility
            curl_fuzzer_profile_fast_ftp)
        target_compile_definitions(ftp_mock_server_test PRIVATE
            PROTO_FUZZER_SCENARIO_DIR="${SCENARIO_SRC_DIR}")
        curl_add_proto_peer_test(smtp_mock_server_test
            tests/smtp_mock_server_test.cc
            proto_fuzzer/smtp_mock_server.cc
            proto_fuzzer/allocation_fault_injection.cc)
        curl_add_proto_peer_test(imap_mock_server_test
            tests/imap_mock_server_test.cc
            proto_fuzzer/imap_mock_server.cc)
        target_sources(imap_mock_server_test PRIVATE
            $<TARGET_OBJECTS:curl_fuzzer_profile_compatibility>
            $<TARGET_OBJECTS:curl_fuzzer_profile_fast_imap>)
        target_include_directories(imap_mock_server_test PRIVATE
            ${PROTO_FUZZER_PROFILE_DIR}/compatibility
            ${PROTO_FUZZER_PROFILE_DIR}/fast_imap)
        add_dependencies(imap_mock_server_test
            curl_fuzzer_profile_compatibility
            curl_fuzzer_profile_fast_imap)
        target_compile_definitions(imap_mock_server_test PRIVATE
            PROTO_FUZZER_SCENARIO_DIR="${SCENARIO_SRC_DIR}")
        curl_add_proto_peer_test(pop3_mock_server_test
            tests/pop3_mock_server_test.cc
            proto_fuzzer/pop3_mock_server.cc
            proto_fuzzer/allocation_fault_injection.cc)
        curl_add_proto_peer_test(mqtt_mock_server_test
            tests/mqtt_mock_server_test.cc
            proto_fuzzer/mqtt_mock_server.cc)
        curl_add_proto_peer_test(proxy_transport_mock_server_test
            tests/proxy_transport_mock_server_test.cc
            proto_fuzzer/socks4_mock_server.cc)
        curl_add_proto_peer_test(http_transport_mock_server_test
            tests/http_transport_mock_server_test.cc
            proto_fuzzer/http_transport_mock_server.cc
            proto_fuzzer/target_policy.cc
            proto_fuzzer/telnet_scenario.cc)
        target_sources(http_transport_mock_server_test PRIVATE
            $<TARGET_OBJECTS:curl_fuzzer_profile_compatibility>
            $<TARGET_OBJECTS:curl_fuzzer_profile_deep_http>)
        target_include_directories(http_transport_mock_server_test PRIVATE
            ${PROTO_FUZZER_PROFILE_DIR}/compatibility
            ${PROTO_FUZZER_PROFILE_DIR}/deep_http)
        add_dependencies(http_transport_mock_server_test
            curl_fuzzer_profile_compatibility
            curl_fuzzer_profile_deep_http)
        target_compile_definitions(http_transport_mock_server_test PRIVATE
            PROTO_FUZZER_SCENARIO_DIR="${SCENARIO_SRC_DIR}")
        curl_add_proto_peer_test(proxy_option_mock_server_test
            tests/proxy_option_mock_server_test.cc
            proto_fuzzer/proxy_option_mock_server.cc
            proto_fuzzer/happy_eyeballs_mock_server.cc)
        curl_add_proto_peer_test(dict_mock_server_test
            tests/dict_mock_server_test.cc
            proto_fuzzer/dict_mock_server.cc)
        curl_add_proto_peer_test(gopher_mock_server_test
            tests/gopher_mock_server_test.cc
            proto_fuzzer/gopher_mock_server.cc)
        curl_add_proto_peer_test(ldap_mock_server_test
            tests/ldap_mock_server_test.cc
            proto_fuzzer/ldap_mock_server.cc)
        # LDAPS wraps the same BER peer in the in-process OpenSSL acceptor.
        # Keep it with the TLS-aware executables so the plaintext LDAP test
        # remains available on builds whose curl omits a TLS backend.
        if(TARGET openssl_external)
            curl_add_proto_peer_test(ldaps_mock_server_test
                tests/ldaps_mock_server_test.cc
                proto_fuzzer/ldap_mock_server.cc
                proto_fuzzer/ldaps_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc)
            target_compile_definitions(ldaps_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(ldaps_mock_server_test PRIVATE
                ${OPENSSL_INSTALL_DIR}/include)
            add_dependencies(ldaps_mock_server_test openssl_external)
        endif()
        curl_add_proto_peer_test(rtsp_mock_server_test
            tests/rtsp_mock_server_test.cc
            proto_fuzzer/rtsp_mock_server.cc)

        # The SMTPS peer needs the in-process OpenSSL carrier in addition to
        # the plaintext SMTP implementation. Keep this executable separate so
        # the TLS-free SMTP test remains available on builds without OpenSSL.
        if(TARGET openssl_external)
            add_executable(smtps_mock_server_test
                tests/smtps_mock_server_test.cc
                proto_fuzzer/allocation_fault_injection.cc
                proto_fuzzer/smtps_mock_server.cc
                proto_fuzzer/smtp_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_pingpong_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(smtps_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(smtps_mock_server_test PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(smtps_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(smtps_mock_server_test PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(smtps_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m)
            target_link_options(smtps_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(smtps_mock_server_test
                ${FUZZ_DEPS}
                openssl_external
                zlib_external
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME smtps_mock_server_test
                COMMAND smtps_mock_server_test)
            set_tests_properties(smtps_mock_server_test PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests smtps_mock_server_test)

            # The implicit-TLS IMAP peer needs the OpenSSL carrier on top of
            # the plaintext IMAP implementation, so it gets its own executable
            # and leaves imap_mock_server_test runnable without OpenSSL.
            add_executable(imaps_mock_server_test
                tests/imaps_mock_server_test.cc
                proto_fuzzer/imaps_mock_server.cc
                proto_fuzzer/imap_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_pingpong_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(imaps_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(imaps_mock_server_test PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(imaps_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(imaps_mock_server_test PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(imaps_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m)
            target_link_options(imaps_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(imaps_mock_server_test
                ${FUZZ_DEPS}
                openssl_external
                zlib_external
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME imaps_mock_server_test
                COMMAND imaps_mock_server_test)
            set_tests_properties(imaps_mock_server_test PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests imaps_mock_server_test)

            # POP3S follows the same split: the dedicated executable links the
            # implicit-TLS peer and the plaintext POP3 parser it extends.
            add_executable(pop3s_mock_server_test
                tests/pop3s_mock_server_test.cc
                proto_fuzzer/allocation_fault_injection.cc
                proto_fuzzer/pop3s_mock_server.cc
                proto_fuzzer/pop3_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_pingpong_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(pop3s_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(pop3s_mock_server_test PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(pop3s_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(pop3s_mock_server_test PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(pop3s_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m)
            target_link_options(pop3s_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(pop3s_mock_server_test
                ${FUZZ_DEPS}
                openssl_external
                zlib_external
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME pop3s_mock_server_test
                COMMAND pop3s_mock_server_test)
            set_tests_properties(pop3s_mock_server_test PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests pop3s_mock_server_test)
        endif()

        # The MQTTS peer needs the in-process OpenSSL carrier in addition to the
        # plaintext MQTT implementation. Keep this executable separate so the
        # TLS-free MQTT test remains available on builds without OpenSSL.
        if(TARGET openssl_external)
            add_executable(mqtts_mock_server_test
                tests/mqtts_mock_server_test.cc
                proto_fuzzer/mqtts_mock_server.cc
                proto_fuzzer/mqtt_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(mqtts_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(mqtts_mock_server_test PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(mqtts_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(mqtts_mock_server_test PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(mqtts_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m)
            target_link_options(mqtts_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(mqtts_mock_server_test
                ${FUZZ_DEPS}
                openssl_external
                zlib_external
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME mqtts_mock_server_test
                COMMAND mqtts_mock_server_test)
            set_tests_properties(mqtts_mock_server_test PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests mqtts_mock_server_test)
        endif()

        # The FTPS peer layers the OpenSSL carrier over both FTP connections.
        # Keep it separate from the plaintext FTP test so builds without
        # OpenSSL still exercise the command and data-channel state machine.
        if(TARGET openssl_external)
            add_executable(ftps_mock_server_test
                tests/ftps_mock_server_test.cc
                proto_fuzzer/allocation_fault_injection.cc
                proto_fuzzer/ftps_mock_server.cc
                proto_fuzzer/ftp_mock_server.cc
                proto_fuzzer/tls_mock_server.cc
                proto_fuzzer/tls_session_archive.cc
                proto_fuzzer/tls_test_credential_cache.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(ftps_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(ftps_mock_server_test PRIVATE ${COMMON_FLAGS})
            target_compile_definitions(ftps_mock_server_test PRIVATE
                PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
            target_include_directories(ftps_mock_server_test PRIVATE
                ${CURL_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE}
                ${OPENSSL_INSTALL_DIR}/include)
            target_link_libraries(ftps_mock_server_test PRIVATE
                ${CURL_LIB_DIR}/libcurl.a
                ${CURL_STATIC_DEPENDENCY_LIBS}
                "-Wl,@${LPM_LINK_RSP}"
                pthread
                m)
            target_link_options(ftps_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(ftps_mock_server_test
                ${FUZZ_DEPS}
                openssl_external
                zlib_external
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME ftps_mock_server_test
                COMMAND ftps_mock_server_test)
            set_tests_properties(ftps_mock_server_test PROPERTIES TIMEOUT 5)
            add_dependencies(fuzzer_unit_tests ftps_mock_server_test)
        endif()

        if(BUILD_HTTP3_VARIANT)
            add_executable(http3_mock_server_test
                tests/http3_mock_server_test.cc
                proto_fuzzer/http3_mock_server.cc
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server>
                $<TARGET_OBJECTS:curl_fuzzer_test_mock_server_base>
                $<TARGET_OBJECTS:curl_fuzzer_test_multi_socket_driver>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_apply>
                $<TARGET_OBJECTS:curl_fuzzer_test_option_model>
                $<TARGET_OBJECTS:curl_fuzzer_test_request_data>
                $<TARGET_OBJECTS:curl_fuzzer_test_ws_frame>
                $<TARGET_OBJECTS:curl_fuzzer_proto_schema>)
            target_compile_features(http3_mock_server_test PRIVATE cxx_std_17)
            target_compile_options(http3_mock_server_test PRIVATE
                ${COMMON_FLAGS})
            target_include_directories(http3_mock_server_test PRIVATE
                ${CURL_HTTP3_INCLUDE_DIRS}
                ${CMAKE_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}
                ${LPM_PB_INCLUDE})
            target_link_libraries(http3_mock_server_test PRIVATE
                curl_client_http3
                "-Wl,@${LPM_LINK_RSP}")
            target_link_options(http3_mock_server_test PRIVATE
                ${COVERAGE_LINK_FLAGS})
            add_dependencies(http3_mock_server_test
                curl_http3_external
                ${CURL_HTTP3_DEPS}
                libprotobuf_mutator_external
                lpm_link_rsp)
            add_test(NAME http3_mock_server_test
                COMMAND http3_mock_server_test)
            set_tests_properties(http3_mock_server_test PROPERTIES TIMEOUT 10)
            add_dependencies(fuzzer_unit_tests http3_mock_server_test)
        endif()
    endif()

    # Documentation lint. `cmake --build build --target doxygen-check` runs
    # Doxygen over proto_fuzzer/ and checks its warning log and doc locations.
    # Optional (not a hard dependency of curl_fuzzer_proto), so environments without
    # doxygen installed still succeed.
    find_program(DOXYGEN_EXECUTABLE doxygen)
    if(DOXYGEN_EXECUTABLE)
        set(PROTO_FUZZER_SRC_DIR ${CMAKE_SOURCE_DIR}/proto_fuzzer)
        set(DOXYGEN_OUTPUT_DIR ${CMAKE_BINARY_DIR}/proto_fuzzer_doxygen)
        set(DOXYFILE_OUT ${CMAKE_BINARY_DIR}/proto_fuzzer_Doxyfile)
        set(DOXYGEN_WARN_LOG ${CMAKE_BINARY_DIR}/proto_fuzzer_doxygen_warnings.log)
        set(DOXYGEN_LOCATION_OUTPUT_DIR
            ${CMAKE_BINARY_DIR}/proto_fuzzer_doxygen_locations)
        set(DOXYFILE_LOCATION_OUT
            ${CMAKE_BINARY_DIR}/proto_fuzzer_Doxyfile.locations)
        set(DOXYGEN_LOCATION_CHECK
            ${CMAKE_SOURCE_DIR}/scripts/check_doxygen_doc_locations.py)
        configure_file(
            ${PROTO_FUZZER_SRC_DIR}/Doxyfile.in
            ${DOXYFILE_OUT}
            @ONLY)
        configure_file(
            ${PROTO_FUZZER_SRC_DIR}/Doxyfile.locations.in
            ${DOXYFILE_LOCATION_OUT}
            @ONLY)
        # Doxygen's own exit code is unreliable for some warning categories
        # in 1.9.1; instead, inspect the warn-log ourselves and fail if it is
        # non-empty.
        add_custom_target(doxygen-check
            COMMAND ${CMAKE_COMMAND} -E make_directory ${DOXYGEN_OUTPUT_DIR}
            COMMAND ${CMAKE_COMMAND} -E remove -f ${DOXYGEN_WARN_LOG}
            COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYFILE_OUT}
            COMMAND ${CMAKE_COMMAND}
                    -DWARN_LOG=${DOXYGEN_WARN_LOG}
                    -P ${CMAKE_SOURCE_DIR}/scripts/doxygen_check_log.cmake
            COMMAND ${CMAKE_COMMAND} -E remove_directory
                    ${DOXYGEN_LOCATION_OUTPUT_DIR}
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    ${DOXYGEN_LOCATION_OUTPUT_DIR}
            COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYFILE_LOCATION_OUT}
            COMMAND ${Python3_EXECUTABLE} ${DOXYGEN_LOCATION_CHECK}
                    --xml-dir ${DOXYGEN_LOCATION_OUTPUT_DIR}/xml
            COMMENT "Running Doxygen coverage and doc-location checks on proto_fuzzer/"
            VERBATIM
        )

        set(DOXYGEN_REFERENCE_OUTPUT_DIR
            ${CMAKE_BINARY_DIR}/proto_fuzzer_reference)
        set(DOXYGEN_REFERENCE_WARN_LOG
            ${CMAKE_BINARY_DIR}/proto_fuzzer_reference_warnings.log)
        set(DOXYGEN_REFERENCE_MAINPAGE
            ${PROTO_FUZZER_SRC_DIR}/reference.dox)
        set(DOXYFILE_REFERENCE_OUT
            ${CMAKE_BINARY_DIR}/proto_fuzzer_Doxyfile.pages)
        configure_file(
            ${PROTO_FUZZER_SRC_DIR}/Doxyfile.pages.in
            ${DOXYFILE_REFERENCE_OUT}
            @ONLY)
        # Generate the reference without building ExternalProject dependencies.
        # Keep coverage and placement enforcement ahead of publishing, even if
        # presentation settings hide undocumented entries from the HTML.
        add_custom_target(doxygen-docs
            COMMAND ${CMAKE_COMMAND} -E remove_directory
                    ${DOXYGEN_REFERENCE_OUTPUT_DIR}
            COMMAND ${CMAKE_COMMAND} -E remove -f
                    ${DOXYGEN_REFERENCE_WARN_LOG}
            COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYFILE_REFERENCE_OUT}
            COMMAND ${CMAKE_COMMAND}
                    -DWARN_LOG=${DOXYGEN_REFERENCE_WARN_LOG}
                    -P ${CMAKE_SOURCE_DIR}/scripts/doxygen_check_log.cmake
            DEPENDS doxygen-check
            COMMENT "Generating the proto_fuzzer/ C++ contributor reference"
            VERBATIM
        )
    endif()

    # Formatting lint. `cmake --build build --target clang-format-check` runs
    # clang-format --dry-run -Werror over proto_fuzzer/ using the scoped
    # .clang-format file in that directory. Optional (not a hard dep of
    # curl_fuzzer_proto) so builds in environments without clang-format
    # installed still succeed.
    find_program(CLANG_FORMAT_EXECUTABLE NAMES clang-format clang-format-20
                                               clang-format-19 clang-format-18)
    if(CLANG_FORMAT_EXECUTABLE)
        file(GLOB PROTO_FUZZER_FORMAT_SOURCES
             ${CMAKE_SOURCE_DIR}/proto_fuzzer/*.cc
             ${CMAKE_SOURCE_DIR}/proto_fuzzer/*.h)
        add_custom_target(clang-format-check
            COMMAND ${CLANG_FORMAT_EXECUTABLE} --dry-run -Werror
                    --style=file ${PROTO_FUZZER_FORMAT_SOURCES}
            COMMENT "Running clang-format check on proto_fuzzer/"
            VERBATIM
        )
        add_custom_target(clang-format-fix
            COMMAND ${CLANG_FORMAT_EXECUTABLE} -i
                    --style=file ${PROTO_FUZZER_FORMAT_SOURCES}
            COMMENT "Applying clang-format fixes to proto_fuzzer/"
            VERBATIM
        )
    endif()

    # Aggregate lint target. `cmake --build build --target lint` runs whichever
    # of the individual lint targets were successfully configured (each is
    # gated on its tool being found). Missing tools are a soft skip rather
    # than a hard fail so the top-level lint.sh can report them separately.
    set(LINT_DEPS)
    if(DOXYGEN_EXECUTABLE)
        list(APPEND LINT_DEPS doxygen-check)
    endif()
    if(CLANG_FORMAT_EXECUTABLE)
        list(APPEND LINT_DEPS clang-format-check)
    endif()
    if(LINT_DEPS)
        add_custom_target(lint DEPENDS ${LINT_DEPS})
    endif()
endif()

# Record the exact install prefixes belonging to this configuration. The CI
# cache uses a broad restore key, so trim_cache.sh needs this list to discard
# prefixes left behind by dependency version bumps.
set(CACHE_INSTALL_DIRS
    ${ZLIB_INSTALL_DIR}
    ${ZSTD_INSTALL_DIR}
    ${BROTLI_INSTALL_DIR}
    ${NGHTTP2_INSTALL_DIR}
    ${LIBIDN2_INSTALL_DIR}
    ${OPENLDAP_INSTALL_DIR}
    ${CURL_INSTALL_DIR}
)
if(DEFINED OPENSSL_INSTALL_DIR)
    list(APPEND CACHE_INSTALL_DIRS ${OPENSSL_INSTALL_DIR})
endif()
if(BUILD_GNUTLS_VARIANT)
    list(APPEND CACHE_INSTALL_DIRS
        ${GNUTLS_CACHE_INSTALL_DIRS}
        ${CURL_GNUTLS_INSTALL_DIR})
endif()
if(BUILD_MBEDTLS_VARIANT)
    list(APPEND CACHE_INSTALL_DIRS
        ${MBEDTLS_CACHE_INSTALL_DIRS}
        ${CURL_MBEDTLS_INSTALL_DIR})
endif()
if(BUILD_HTTP3_VARIANT)
    list(APPEND CACHE_INSTALL_DIRS
        ${HTTP3_CACHE_INSTALL_DIRS}
        ${CURL_HTTP3_INSTALL_DIR})
endif()
if(BUILD_GDB)
    list(APPEND CACHE_INSTALL_DIRS ${GDB_INSTALL_DIR})
endif()
if(DEFINED LPM_INSTALL_DIR)
    list(APPEND CACHE_INSTALL_DIRS ${LPM_INSTALL_DIR})
endif()
if(DEFINED HOST_PROTOC_INSTALL_DIR AND
   "$ENV{SANITIZER}" STREQUAL "memory")
    list(APPEND CACHE_INSTALL_DIRS ${HOST_PROTOC_INSTALL_DIR})
endif()

set(CACHE_INSTALL_MANIFEST ${CMAKE_BINARY_DIR}/curl-fuzzer-cache-installs.txt)
file(WRITE ${CACHE_INSTALL_MANIFEST} "")
foreach(install_dir IN LISTS CACHE_INSTALL_DIRS)
    get_filename_component(install_name ${install_dir} NAME)
    file(APPEND ${CACHE_INSTALL_MANIFEST} "${install_name}\n")
endforeach()
