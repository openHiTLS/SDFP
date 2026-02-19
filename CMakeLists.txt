
cmake_minimum_required(VERSION 3.10)

project(SDFProv)

option(BUILD_DEMOS "Build demonstration programs" ON)


if(NOT DEFINED SDF_INCLUDE_DIR)
    if(NOT DEFINED SDF_DIR)
        message(FATAL_ERROR "SDF_DIR or SDF_INCLUDE_DIR must be defined.")
    else()
        set(SDF_INCLUDE_DIR ${SDF_DIR}/include)
    endif()
endif()

if(NOT DEFINED SDF_LIB_DIR)
    if(NOT DEFINED SDF_DIR)
        message(FATAL_ERROR "SDF_DIR or SDF_LIB_DIR must be defined.")
    else()
        set(SDF_LIB_DIR ${SDF_DIR}/lib)
    endif()
endif()

if(NOT DEFINED SDF_NAME)
    message(FATAL_ERROR "SDF_NAME must be defined.")
endif()

if(NOT DEFINED HITLS_DIR)
    message(FATAL_ERROR "HITLS_DIR must be defined.")
else()
    set(HITLS_INCLUDE_DIR ${HITLS_DIR}/include)
    set(HITLS_LIB_DIR ${HITLS_DIR}/lib)
endif()

set(PROVIDER_SRC_DIR ${CMAKE_SOURCE_DIR}/src)
set(PROVIDER_DEMO_DIR ${CMAKE_SOURCE_DIR}/demo)

find_library(HITLS_BSL_LIB libhitls_bsl.a
    PATHS ${HITLS_LIB_DIR}
    REQUIRED
)

find_library(HITLS_CRYPTO_LIB libhitls_crypto.a
    PATHS ${HITLS_LIB_DIR}
    REQUIRED
)


add_library(${PROJECT_NAME} SHARED
    ${PROVIDER_SRC_DIR}/provider.c
    ${PROVIDER_SRC_DIR}/sdf_dl.c
    ${PROVIDER_SRC_DIR}/bsl_asn1.c
    ${PROVIDER_SRC_DIR}/crypt_encode.c
    ${PROVIDER_SRC_DIR}/crypt_util_pkey.c
    ${PROVIDER_SRC_DIR}/crypt_util_mgf.c
    ${PROVIDER_SRC_DIR}/sm2_keymgmt.c
    ${PROVIDER_SRC_DIR}/sm2_sign.c
    ${PROVIDER_SRC_DIR}/sm2_pkeycipher.c
    ${PROVIDER_SRC_DIR}/sm2_keyexch.c
    ${PROVIDER_SRC_DIR}/rsa_keymgmt.c
    ${PROVIDER_SRC_DIR}/rsa_padding.c
    ${PROVIDER_SRC_DIR}/rsa_sign.c
    ${PROVIDER_SRC_DIR}/rsa_pkeycipher.c
    ${PROVIDER_SRC_DIR}/sm3_md.c
    ${PROVIDER_SRC_DIR}/sm4_cipher.c
    ${PROVIDER_SRC_DIR}/sm4_gcm.c
)

target_include_directories(${PROJECT_NAME} PRIVATE
    ${SDF_INCLUDE_DIR}
    ${HITLS_INCLUDE_DIR}/hitls/bsl
    ${HITLS_INCLUDE_DIR}/hitls/crypto
)

target_link_libraries(${PROJECT_NAME} PRIVATE
    ${HITLS_BSL_LIB}
    ${HITLS_CRYPTO_LIB}
    dl
)

# Only export CRYPT_EAL_ProviderInit, hide all other symbols
target_link_options(${PROJECT_NAME} PRIVATE
    -Wl,--version-script=${CMAKE_SOURCE_DIR}/src/version.lds
)

if(BUILD_DEMOS)
    set(DEMO_PROGRAMS
        sm2_sign
        sm2_encrypt
        rsa_sign
        rsa_encrypt
        sm3_hash
        sm4_ecb
        sm4_cbc
        sm4_gcm
    )

    foreach(demo_program ${DEMO_PROGRAMS})
        add_executable(${demo_program} ${PROVIDER_DEMO_DIR}/${demo_program}.c)
        target_include_directories(${demo_program} PRIVATE
            ${PROVIDER_SRC_DIR}
            ${HITLS_INCLUDE_DIR}/hitls/bsl
            ${HITLS_INCLUDE_DIR}/hitls/crypto
        )
        target_link_libraries(${demo_program} PRIVATE
            ${HITLS_BSL_LIB}
            ${HITLS_CRYPTO_LIB}
            pthread
        )
        add_test(NAME ${demo_program} COMMAND ${demo_program})
    endforeach()
endif()

enable_testing()
