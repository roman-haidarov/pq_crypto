#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif
#include <ruby.h>
#include <ruby/thread.h>
#include <ruby/encoding.h>
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "pqcrypto_secure.h"

#ifndef RB_NOGVL_OFFLOAD_SAFE
#define PQ_RB_NOGVL_OFFLOAD_SAFE 0
#else
#define PQ_RB_NOGVL_OFFLOAD_SAFE RB_NOGVL_OFFLOAD_SAFE
#endif

#define PQ_MU_ABSORB_NOGVL_MIN_BYTES 16384

typedef struct {
    int result;
    uint8_t *public_key;
    uint8_t *secret_key;
    const uint8_t *seed;
    size_t seed_len;
} kem_keypair_call_t;

typedef struct {
    int result;
    uint8_t *ciphertext;
    uint8_t *shared_secret;
    const uint8_t *public_key;
    const uint8_t *seed;
    size_t seed_len;
} kem_encapsulate_call_t;

typedef struct {
    int result;
    uint8_t *shared_secret;
    const uint8_t *ciphertext;
    const uint8_t *secret_key;
} kem_decapsulate_call_t;

typedef struct {
    int result;
    uint8_t *expanded_secret_key;
    const uint8_t *secret_key;
} hybrid_expand_call_t;

typedef struct {
    int result;
    uint8_t *shared_secret;
    const uint8_t *ciphertext;
    const uint8_t *expanded_secret_key;
    void *x25519_private_pkey;
} hybrid_decapsulate_expanded_pkey_call_t;

typedef struct {
    hybrid_decapsulate_expanded_pkey_call_t call;
    uint8_t *buffers;
    size_t buffers_len;
} hybrid_decapsulate_expanded_object_context_t;

typedef struct {
    uint8_t expanded_secret_key[PQ_HYBRID_EXPANDED_SECRETKEYBYTES];
    EVP_PKEY *x25519_private_pkey;
} hybrid_expanded_key_wrapper_t;

typedef struct {
    int result;
    uint8_t *public_key;
    uint8_t *secret_key;
    const uint8_t *seed;
    size_t seed_len;
} sign_keypair_call_t;

typedef struct {
    int result;
    uint8_t *signature;
    size_t signature_len;
    uint8_t *message;
    size_t message_len;
    uint8_t *context;
    size_t context_len;
    const uint8_t *secret_key;
    const uint8_t *seed;
    size_t seed_len;
} sign_call_t;

typedef struct {
    int result;
    const uint8_t *signature;
    size_t signature_len;
    uint8_t *message;
    size_t message_len;
    uint8_t *context;
    size_t context_len;
    const uint8_t *public_key;
} verify_call_t;

static VALUE mPQCrypto;
static VALUE ePQCryptoError;
static VALUE ePQCryptoVerificationError;

static void hybrid_expanded_key_wrapper_free(void *ptr) {
    hybrid_expanded_key_wrapper_t *wrapper = (hybrid_expanded_key_wrapper_t *)ptr;
    if (!wrapper) {
        return;
    }
    pq_secure_wipe(wrapper->expanded_secret_key, sizeof(wrapper->expanded_secret_key));
    if (wrapper->x25519_private_pkey) {
        EVP_PKEY_free(wrapper->x25519_private_pkey);
        wrapper->x25519_private_pkey = NULL;
    }
    xfree(wrapper);
}

static size_t hybrid_expanded_key_wrapper_size(const void *ptr) {
    (void)ptr;
    return sizeof(hybrid_expanded_key_wrapper_t);
}

static const rb_data_type_t hybrid_expanded_key_data_type = {
    .wrap_struct_name = "PQCrypto::HybridKEM::ExpandedSecretKey",
    .function =
        {
            .dmark = NULL,
            .dfree = hybrid_expanded_key_wrapper_free,
            .dsize = hybrid_expanded_key_wrapper_size,
            .dcompact = NULL,
            .reserved = {NULL},
        },
    .parent = NULL,
    .data = NULL,
    .flags = RUBY_TYPED_FREE_IMMEDIATELY,
};

static hybrid_expanded_key_wrapper_t *hybrid_expanded_key_unwrap(VALUE obj) {
    hybrid_expanded_key_wrapper_t *wrapper;
    TypedData_Get_Struct(obj, hybrid_expanded_key_wrapper_t, &hybrid_expanded_key_data_type,
                         wrapper);
    if (!wrapper || !wrapper->x25519_private_pkey) {
        rb_raise(ePQCryptoError, "hybrid expanded secret key used after release");
    }
    return wrapper;
}

__attribute__((noreturn)) static void pq_raise_general_error(int err);

static const char *const PQC_CONTAINER_ALGORITHMS[] = {
    "ml_kem_768",
    "ml_kem_768_x25519_xwing",
    "ml_dsa_65",
};

static ID pqc_container_algorithm_ids[sizeof(PQC_CONTAINER_ALGORITHMS) /
                                      sizeof(PQC_CONTAINER_ALGORITHMS[0])];

typedef int (*pq_mldsa_pk_from_sk_fn)(uint8_t *, const uint8_t *);
typedef int (*pq_mldsa_signature_extmu_fn)(uint8_t *, size_t *, const uint8_t *, const uint8_t *);
typedef int (*pq_mldsa_verify_extmu_fn)(const uint8_t *, size_t, const uint8_t *, const uint8_t *);

typedef struct {
    const char *name;
    size_t public_key_len;
    size_t secret_key_len;
    size_t signature_len;
    pq_mldsa_pk_from_sk_fn pk_from_sk;
    pq_mldsa_signature_extmu_fn signature_extmu;
    pq_mldsa_verify_extmu_fn verify_extmu;
} pq_mldsa_profile_t;

static const pq_mldsa_profile_t MLDSA_PROFILES[] = {
    {"ml_dsa_44", MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES,
     pqcr_mldsa44_pk_from_sk, pq_mldsa44_signature_extmu_compat, pq_mldsa44_verify_extmu_compat},
    {"ml_dsa_65", MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES,
     pqcr_mldsa65_pk_from_sk, pq_mldsa65_signature_extmu_compat, pq_mldsa65_verify_extmu_compat},
    {"ml_dsa_87", MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES,
     pqcr_mldsa87_pk_from_sk, pq_mldsa87_signature_extmu_compat, pq_mldsa87_verify_extmu_compat},
};

static const pq_mldsa_profile_t *pq_mldsa_profile_from_value(VALUE algorithm) {
    ID id;
    const char *name;

    if (!SYMBOL_P(algorithm)) {
        rb_raise(rb_eArgError, "ML-DSA algorithm must be a Symbol");
    }

    id = SYM2ID(algorithm);
    name = rb_id2name(id);
    if (!name) {
        rb_raise(rb_eArgError, "Invalid ML-DSA algorithm symbol");
    }

    for (size_t i = 0; i < sizeof(MLDSA_PROFILES) / sizeof(MLDSA_PROFILES[0]); ++i) {
        if (strcmp(name, MLDSA_PROFILES[i].name) == 0) {
            return &MLDSA_PROFILES[i];
        }
    }

    rb_raise(ePQCryptoError, "Unsupported ML-DSA algorithm: %s", name);
}

static void pq_init_algorithm_ids(void) {
    for (size_t i = 0; i < sizeof(PQC_CONTAINER_ALGORITHMS) / sizeof(PQC_CONTAINER_ALGORITHMS[0]);
         ++i) {
        pqc_container_algorithm_ids[i] = rb_intern(PQC_CONTAINER_ALGORITHMS[i]);
    }
}

static const char *pq_algorithm_symbol_to_cstr(VALUE algorithm) {
    if (SYMBOL_P(algorithm)) {
        ID id = SYM2ID(algorithm);
        for (size_t i = 0;
             i < sizeof(PQC_CONTAINER_ALGORITHMS) / sizeof(PQC_CONTAINER_ALGORITHMS[0]); ++i) {
            if (id == pqc_container_algorithm_ids[i]) {
                return PQC_CONTAINER_ALGORITHMS[i];
            }
        }
    } else {
        VALUE str = StringValue(algorithm);
        const char *ptr = RSTRING_PTR(str);
        size_t len = (size_t)RSTRING_LEN(str);
        for (size_t i = 0;
             i < sizeof(PQC_CONTAINER_ALGORITHMS) / sizeof(PQC_CONTAINER_ALGORITHMS[0]); ++i) {
            size_t algorithm_len = strlen(PQC_CONTAINER_ALGORITHMS[i]);
            if (len == algorithm_len && memcmp(ptr, PQC_CONTAINER_ALGORITHMS[i], len) == 0) {
                return PQC_CONTAINER_ALGORITHMS[i];
            }
        }
    }
    rb_raise(rb_eArgError, "Unsupported serialization algorithm");
}

static VALUE pq_algorithm_cstr_to_symbol(const char *algorithm) {
    for (size_t i = 0; i < sizeof(PQC_CONTAINER_ALGORITHMS) / sizeof(PQC_CONTAINER_ALGORITHMS[0]);
         ++i) {
        if (strcmp(algorithm, PQC_CONTAINER_ALGORITHMS[i]) == 0) {
            return ID2SYM(pqc_container_algorithm_ids[i]);
        }
    }
    rb_raise(rb_eArgError, "Unsupported serialization algorithm");
}

#define PQ_KEM_KEYPAIR_NOGVL_VARIANTS(X) \
    X(ml_kem, mlkem)                     \
    X(ml_kem_512, mlkem512)              \
    X(ml_kem_1024, mlkem1024)

#define PQ_DEFINE_KEM_KEYPAIR_NOGVL(rb_name, c_name)                                         \
    static void *pq_##rb_name##_keypair_nogvl(void *arg) {                                   \
        kem_keypair_call_t *call = (kem_keypair_call_t *)arg;                                \
        call->result = pq_##c_name##_keypair(call->public_key, call->secret_key);            \
        return NULL;                                                                         \
    }                                                                                        \
    static void *pq_##rb_name##_keypair_from_seed_nogvl(void *arg) {                         \
        kem_keypair_call_t *call = (kem_keypair_call_t *)arg;                                \
        call->result =                                                                       \
            pq_##c_name##_keypair_from_seed(call->public_key, call->secret_key, call->seed); \
        return NULL;                                                                         \
    }

PQ_KEM_KEYPAIR_NOGVL_VARIANTS(PQ_DEFINE_KEM_KEYPAIR_NOGVL)

#undef PQ_DEFINE_KEM_KEYPAIR_NOGVL

#define PQ_DEFINE_KEM_ENCAP_DECAP_NOGVL(rb_name, c_name)                                        \
    static void *pq_##rb_name##_encapsulate_nogvl(void *arg) {                                  \
        kem_encapsulate_call_t *call = (kem_encapsulate_call_t *)arg;                           \
        call->result =                                                                          \
            pq_##c_name##_encapsulate(call->ciphertext, call->shared_secret, call->public_key); \
        return NULL;                                                                            \
    }                                                                                           \
    static void *pq_##rb_name##_decapsulate_nogvl(void *arg) {                                  \
        kem_decapsulate_call_t *call = (kem_decapsulate_call_t *)arg;                           \
        call->result =                                                                          \
            pq_##c_name##_decapsulate(call->shared_secret, call->ciphertext, call->secret_key); \
        return NULL;                                                                            \
    }

PQ_KEM_KEYPAIR_NOGVL_VARIANTS(PQ_DEFINE_KEM_ENCAP_DECAP_NOGVL)

#undef PQ_DEFINE_KEM_ENCAP_DECAP_NOGVL

static void *pq_testing_ml_kem_keypair_nogvl(void *arg) {
    kem_keypair_call_t *call = (kem_keypair_call_t *)arg;
    call->result = pq_testing_mlkem_keypair_from_seed(call->public_key, call->secret_key,
                                                      call->seed, call->seed_len);
    return NULL;
}

#define PQ_DEFINE_KEM_TESTING_ENCAP_NOGVL(rb_name, c_name)                                        \
    static void *pq_testing_##rb_name##_encapsulate_nogvl(void *arg) {                            \
        kem_encapsulate_call_t *call = (kem_encapsulate_call_t *)arg;                             \
        call->result = pq_testing_##c_name##_encapsulate_from_seed(                               \
            call->ciphertext, call->shared_secret, call->public_key, call->seed, call->seed_len); \
        return NULL;                                                                              \
    }

PQ_KEM_KEYPAIR_NOGVL_VARIANTS(PQ_DEFINE_KEM_TESTING_ENCAP_NOGVL)

#undef PQ_DEFINE_KEM_TESTING_ENCAP_NOGVL

static void *pq_hybrid_kem_keypair_nogvl(void *arg) {
    kem_keypair_call_t *call = (kem_keypair_call_t *)arg;
    call->result = pq_hybrid_kem_keypair(call->public_key, call->secret_key);
    return NULL;
}

static void *pq_hybrid_kem_encapsulate_nogvl(void *arg) {
    kem_encapsulate_call_t *call = (kem_encapsulate_call_t *)arg;
    call->result =
        pq_hybrid_kem_encapsulate(call->ciphertext, call->shared_secret, call->public_key);
    return NULL;
}

static void *pq_hybrid_kem_expand_secret_key_nogvl(void *arg) {
    hybrid_expand_call_t *call = (hybrid_expand_call_t *)arg;
    call->result = pq_hybrid_kem_expand_secret_key(call->expanded_secret_key, call->secret_key);
    return NULL;
}

static void *pq_hybrid_kem_decapsulate_nogvl(void *arg) {
    kem_decapsulate_call_t *call = (kem_decapsulate_call_t *)arg;
    call->result =
        pq_hybrid_kem_decapsulate(call->shared_secret, call->ciphertext, call->secret_key);
    return NULL;
}

static void *pq_hybrid_kem_decapsulate_expanded_nogvl(void *arg) {
    kem_decapsulate_call_t *call = (kem_decapsulate_call_t *)arg;
    call->result =
        pq_hybrid_kem_decapsulate_expanded(call->shared_secret, call->ciphertext, call->secret_key);
    return NULL;
}

static void *pq_hybrid_kem_decapsulate_expanded_pkey_nogvl(void *arg) {
    hybrid_decapsulate_expanded_pkey_call_t *call = (hybrid_decapsulate_expanded_pkey_call_t *)arg;
    call->result = pq_hybrid_kem_decapsulate_expanded_pkey(call->shared_secret, call->ciphertext,
                                                           call->expanded_secret_key,
                                                           call->x25519_private_pkey);
    return NULL;
}

#define PQ_DEFINE_SIGN_KEYPAIR_NOGVL(rb_name, c_call)              \
    static void *pq_##rb_name##_nogvl(void *arg) {                 \
        sign_keypair_call_t *call = (sign_keypair_call_t *)arg;    \
        call->result = c_call(call->public_key, call->secret_key); \
        return NULL;                                               \
    }

PQ_DEFINE_SIGN_KEYPAIR_NOGVL(sign_keypair, pq_sign_keypair)
PQ_DEFINE_SIGN_KEYPAIR_NOGVL(mldsa_44_sign_keypair, pq_mldsa44_sign_keypair)
PQ_DEFINE_SIGN_KEYPAIR_NOGVL(mldsa_87_sign_keypair, pq_mldsa87_sign_keypair)

#undef PQ_DEFINE_SIGN_KEYPAIR_NOGVL

#define PQ_DEFINE_SIGN_KEYPAIR_FROM_SEED_NOGVL(rb_name, c_call)                \
    static void *pq_##rb_name##_nogvl(void *arg) {                             \
        sign_keypair_call_t *call = (sign_keypair_call_t *)arg;                \
        call->result = c_call(call->public_key, call->secret_key, call->seed); \
        return NULL;                                                           \
    }

PQ_DEFINE_SIGN_KEYPAIR_FROM_SEED_NOGVL(mldsa_44_keypair_from_seed, pq_mldsa44_keypair_from_seed)
PQ_DEFINE_SIGN_KEYPAIR_FROM_SEED_NOGVL(mldsa_keypair_from_seed, pq_mldsa_keypair_from_seed)
PQ_DEFINE_SIGN_KEYPAIR_FROM_SEED_NOGVL(mldsa_87_keypair_from_seed, pq_mldsa87_keypair_from_seed)

#undef PQ_DEFINE_SIGN_KEYPAIR_FROM_SEED_NOGVL

#define PQ_DEFINE_SIGN_NOGVL(rb_name, c_call)                                               \
    static void *pq_##rb_name##_nogvl(void *arg) {                                          \
        sign_call_t *call = (sign_call_t *)arg;                                             \
        call->result =                                                                      \
            c_call(call->signature, &call->signature_len, call->message, call->message_len, \
                   call->context, call->context_len, call->secret_key);                     \
        return NULL;                                                                        \
    }

PQ_DEFINE_SIGN_NOGVL(sign, pq_sign)
PQ_DEFINE_SIGN_NOGVL(mldsa_44_sign, pq_mldsa44_sign)
PQ_DEFINE_SIGN_NOGVL(mldsa_87_sign, pq_mldsa87_sign)

#undef PQ_DEFINE_SIGN_NOGVL

static void *pq_testing_sign_keypair_nogvl(void *arg) {
    sign_keypair_call_t *call = (sign_keypair_call_t *)arg;
    call->result = pq_testing_mldsa_keypair_from_seed(call->public_key, call->secret_key,
                                                      call->seed, call->seed_len);
    return NULL;
}

static void *pq_testing_sign_nogvl(void *arg) {
    sign_call_t *call = (sign_call_t *)arg;
    call->result = pq_testing_mldsa_sign_from_seed(call->signature, &call->signature_len,
                                                   call->message, call->message_len,
                                                   call->secret_key, call->seed, call->seed_len);
    return NULL;
}

#define PQ_DEFINE_TESTING_KEYPAIR_FROM_SEED(rb_name, c_call)                                   \
    static void *pq_testing_##rb_name##_keypair_nogvl(void *arg) {                             \
        sign_keypair_call_t *call = (sign_keypair_call_t *)arg;                                \
        call->result = c_call(call->public_key, call->secret_key, call->seed, call->seed_len); \
        return NULL;                                                                           \
    }

#define PQ_DEFINE_TESTING_SIGN_FROM_SEED(rb_name, c_call)                                       \
    static void *pq_testing_##rb_name##_sign_nogvl(void *arg) {                                 \
        sign_call_t *call = (sign_call_t *)arg;                                                 \
        call->result = c_call(call->signature, &call->signature_len, call->message,             \
                              call->message_len, call->secret_key, call->seed, call->seed_len); \
        return NULL;                                                                            \
    }

PQ_DEFINE_TESTING_KEYPAIR_FROM_SEED(mldsa_44, pq_testing_mldsa44_keypair_from_seed)
PQ_DEFINE_TESTING_KEYPAIR_FROM_SEED(mldsa_87, pq_testing_mldsa87_keypair_from_seed)

PQ_DEFINE_TESTING_SIGN_FROM_SEED(mldsa_44, pq_testing_mldsa44_sign_from_seed)
PQ_DEFINE_TESTING_SIGN_FROM_SEED(mldsa_87, pq_testing_mldsa87_sign_from_seed)

#undef PQ_DEFINE_TESTING_KEYPAIR_FROM_SEED
#undef PQ_DEFINE_TESTING_SIGN_FROM_SEED

#define PQ_DEFINE_VERIFY_NOGVL(rb_name, c_call)                                            \
    static void *pq_##rb_name##_nogvl(void *arg) {                                         \
        verify_call_t *call = (verify_call_t *)arg;                                        \
        call->result =                                                                     \
            c_call(call->signature, call->signature_len, call->message, call->message_len, \
                   call->context, call->context_len, call->public_key);                    \
        return NULL;                                                                       \
    }

PQ_DEFINE_VERIFY_NOGVL(verify, pq_verify)
PQ_DEFINE_VERIFY_NOGVL(mldsa_44_verify, pq_mldsa44_verify)
PQ_DEFINE_VERIFY_NOGVL(mldsa_87_verify, pq_mldsa87_verify)

#undef PQ_DEFINE_VERIFY_NOGVL

static uint8_t *pq_alloc_buffer(size_t len) {
    if (len == 0) {
        return NULL;
    }

    uint8_t *buffer = malloc(len);
    if (!buffer) {
        rb_raise(rb_eNoMemError, "Memory allocation failed");
    }

    return buffer;
}

static uint8_t *pq_copy_ruby_string(VALUE string, size_t *len_out) {
    StringValue(string);

    size_t len = (size_t)RSTRING_LEN(string);
    *len_out = len;

    if (len == 0) {
        return NULL;
    }

    uint8_t *copy = pq_alloc_buffer(len);
    memcpy(copy, RSTRING_PTR(string), len);
    return copy;
}

static VALUE pq_string_from_buffer(const uint8_t *buffer, size_t len) {
    return rb_enc_str_new((const char *)buffer, (long)len, rb_ascii8bit_encoding());
}

static void pq_wipe_and_free(uint8_t *buffer, size_t len) {
    if (buffer) {
        pq_secure_wipe(buffer, len);
        free(buffer);
    }
}

static void pq_free_buffer(uint8_t *buffer) {
    free(buffer);
}

static void pq_validate_bytes_argument(VALUE value, size_t expected_len, const char *what) {
    StringValue(value);
    if ((size_t)RSTRING_LEN(value) != expected_len) {
        rb_raise(rb_eArgError, "Invalid %s length", what);
    }
}

static VALUE pq_build_binary_pair(const uint8_t *first, size_t first_len, const uint8_t *second,
                                  size_t second_len) {
    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(first, first_len));
    rb_ary_push(result, pq_string_from_buffer(second, second_len));
    return result;
}

static VALUE pq_build_algorithm_key_pair(const char *algorithm, const uint8_t *key,
                                         size_t key_len) {
    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_algorithm_cstr_to_symbol(algorithm));
    rb_ary_push(result, pq_string_from_buffer(key, key_len));
    return result;
}

static VALUE pq_run_kem_keypair(void *(*nogvl)(void *), size_t public_key_len,
                                size_t secret_key_len) {
    kem_keypair_call_t call = {0};
    VALUE result;

    call.public_key = pq_alloc_buffer(public_key_len);
    call.secret_key = pq_alloc_buffer(secret_key_len);

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, secret_key_len);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    result = pq_build_binary_pair(call.public_key, public_key_len, call.secret_key, secret_key_len);
    free(call.public_key);
    pq_wipe_and_free(call.secret_key, secret_key_len);
    return result;
}

static VALUE pq_run_kem_encapsulate(void *(*nogvl)(void *), VALUE public_key, size_t public_key_len,
                                    size_t ciphertext_len, size_t shared_secret_len) {
    kem_encapsulate_call_t call = {0};
    VALUE result;
    size_t copied_public_key_len = 0;

    pq_validate_bytes_argument(public_key, public_key_len, "public key");

    call.public_key = pq_copy_ruby_string(public_key, &copied_public_key_len);
    call.ciphertext = pq_alloc_buffer(ciphertext_len);
    call.shared_secret = pq_alloc_buffer(shared_secret_len);

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.public_key, copied_public_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.shared_secret, shared_secret_len);
        free(call.ciphertext);
        pq_raise_general_error(call.result);
    }

    result = pq_build_binary_pair(call.ciphertext, ciphertext_len, call.shared_secret,
                                  shared_secret_len);
    free(call.ciphertext);
    pq_wipe_and_free(call.shared_secret, shared_secret_len);
    return result;
}

static VALUE pq_run_kem_decapsulate(void *(*nogvl)(void *), VALUE ciphertext, size_t ciphertext_len,
                                    VALUE secret_key, size_t secret_key_len,
                                    size_t shared_secret_len) {
    kem_decapsulate_call_t call = {0};
    VALUE result;
    size_t copied_ciphertext_len = 0;
    size_t copied_secret_key_len = 0;

    pq_validate_bytes_argument(ciphertext, ciphertext_len, "ciphertext");
    pq_validate_bytes_argument(secret_key, secret_key_len, "secret key");

    call.ciphertext = pq_copy_ruby_string(ciphertext, &copied_ciphertext_len);
    call.secret_key = pq_copy_ruby_string(secret_key, &copied_secret_key_len);
    call.shared_secret = pq_alloc_buffer(shared_secret_len);

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.ciphertext, copied_ciphertext_len);
    pq_wipe_and_free((uint8_t *)call.secret_key, copied_secret_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.shared_secret, shared_secret_len);
        pq_raise_general_error(call.result);
    }

    result = pq_string_from_buffer(call.shared_secret, shared_secret_len);
    pq_wipe_and_free(call.shared_secret, shared_secret_len);
    return result;
}

static VALUE pq_run_sign_keypair(void *(*nogvl)(void *), size_t public_key_len,
                                 size_t secret_key_len) {
    sign_keypair_call_t call = {0};
    VALUE result;

    call.public_key = pq_alloc_buffer(public_key_len);
    call.secret_key = pq_alloc_buffer(secret_key_len);

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, secret_key_len);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    result = pq_build_binary_pair(call.public_key, public_key_len, call.secret_key, secret_key_len);
    free(call.public_key);
    pq_wipe_and_free(call.secret_key, secret_key_len);
    return result;
}

typedef int (*pq_export_der_fn)(uint8_t **, size_t *, const uint8_t *, size_t, const char *);
typedef int (*pq_export_pem_fn)(char **, size_t *, const uint8_t *, size_t, const char *);
typedef int (*pq_import_der_fn)(char **, uint8_t **, size_t *, const uint8_t *, size_t);
typedef int (*pq_import_pem_fn)(char **, uint8_t **, size_t *, const char *, size_t);

static VALUE pq_export_container_der(VALUE algorithm, VALUE key_bytes, pq_export_der_fn fn) {
    uint8_t *out = NULL;
    size_t out_len = 0;
    VALUE result;
    int ret;

    StringValue(key_bytes);
    ret = fn(&out, &out_len, (const uint8_t *)RSTRING_PTR(key_bytes),
             (size_t)RSTRING_LEN(key_bytes), pq_algorithm_symbol_to_cstr(algorithm));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);

    result = pq_string_from_buffer(out, out_len);
    pq_secure_wipe(out, out_len);
    free(out);
    return result;
}

static VALUE pq_export_container_pem(VALUE algorithm, VALUE key_bytes, pq_export_pem_fn fn) {
    char *out = NULL;
    size_t out_len = 0;
    VALUE result;
    int ret;

    StringValue(key_bytes);
    ret = fn(&out, &out_len, (const uint8_t *)RSTRING_PTR(key_bytes),
             (size_t)RSTRING_LEN(key_bytes), pq_algorithm_symbol_to_cstr(algorithm));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);

    result = rb_utf8_str_new(out, (long)out_len);
    pq_secure_wipe(out, out_len);
    free(out);
    return result;
}

static VALUE pq_import_container_der(VALUE der, pq_import_der_fn fn) {
    char *algorithm = NULL;
    uint8_t *key = NULL;
    size_t key_len = 0;
    VALUE result;
    int ret;

    StringValue(der);
    ret =
        fn(&algorithm, &key, &key_len, (const uint8_t *)RSTRING_PTR(der), (size_t)RSTRING_LEN(der));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);

    result = pq_build_algorithm_key_pair(algorithm, key, key_len);
    free(algorithm);
    pq_secure_wipe(key, key_len);
    free(key);
    return result;
}

static VALUE pq_import_container_pem(VALUE pem, pq_import_pem_fn fn) {
    char *algorithm = NULL;
    uint8_t *key = NULL;
    size_t key_len = 0;
    VALUE result;
    int ret;

    StringValue(pem);
    ret = fn(&algorithm, &key, &key_len, RSTRING_PTR(pem), (size_t)RSTRING_LEN(pem));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);

    result = pq_build_algorithm_key_pair(algorithm, key, key_len);
    free(algorithm);
    pq_secure_wipe(key, key_len);
    free(key);
    return result;
}

__attribute__((noreturn)) static void pq_raise_general_error(int err) {
    switch (err) {
    case PQ_ERROR_KEYPAIR:
        rb_raise(ePQCryptoError, "Keypair generation failed");
        break;
    case PQ_ERROR_ENCAPSULATE:
        rb_raise(ePQCryptoError, "Encapsulation failed");
        break;
    case PQ_ERROR_DECAPSULATE:
        rb_raise(ePQCryptoError, "Decapsulation failed");
        break;
    case PQ_ERROR_SIGN:
        rb_raise(ePQCryptoError, "Signing failed");
        break;
    case PQ_ERROR_VERIFY:
        rb_raise(ePQCryptoError, "Verification failed");
        break;
    case PQ_ERROR_RANDOM:
        rb_raise(ePQCryptoError, "Random number generation failed");
        break;
    case PQ_ERROR_KDF:
        rb_raise(ePQCryptoError, "Key derivation failed");
        break;
    case PQ_ERROR_BUFFER:
        rb_raise(ePQCryptoError, "Buffer error");
        break;
    case PQ_ERROR_NOMEM:
        rb_raise(rb_eNoMemError, "Memory allocation failed");
        break;
    case PQ_ERROR_OPENSSL:
        rb_raise(ePQCryptoError, "OpenSSL error");
        break;
    case PQ_ERROR_INVALID_PUBLIC_KEY:
        rb_raise(ePQCryptoError, "Invalid public key");
        break;
    case PQ_ERROR_INVALID_SECRET_KEY:
        rb_raise(ePQCryptoError, "Invalid secret key");
        break;
    default:
        rb_raise(ePQCryptoError, "Unknown error: %d", err);
        break;
    }
}

static VALUE pq_run_kem_keypair_from_seed(void *(*nogvl)(void *), VALUE seed, size_t public_key_len,
                                          size_t secret_key_len) {
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 64) {
        rb_raise(rb_eArgError, "ML-KEM seed must be 64 bytes (FIPS 203 d||z)");
    }

    kem_keypair_call_t call = {0};
    size_t seed_len = 0;
    call.public_key = pq_alloc_buffer(public_key_len);
    call.secret_key = pq_alloc_buffer(secret_key_len);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, secret_key_len);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.public_key, public_key_len));
    rb_ary_push(result, pq_string_from_buffer(call.secret_key, secret_key_len));

    free(call.public_key);
    pq_wipe_and_free(call.secret_key, secret_key_len);
    return result;
}

#define PQ_RUBY_KEM_VARIANTS(X)                                                                   \
    X(ml_kem, PQ_MLKEM_PUBLICKEYBYTES, PQ_MLKEM_SECRETKEYBYTES, PQ_MLKEM_CIPHERTEXTBYTES,         \
      PQ_MLKEM_SHAREDSECRETBYTES)                                                                 \
    X(ml_kem_512, MLKEM512_PUBLICKEYBYTES, MLKEM512_SECRETKEYBYTES, MLKEM512_CIPHERTEXTBYTES,     \
      MLKEM512_SHAREDSECRETBYTES)                                                                 \
    X(ml_kem_1024, MLKEM1024_PUBLICKEYBYTES, MLKEM1024_SECRETKEYBYTES, MLKEM1024_CIPHERTEXTBYTES, \
      MLKEM1024_SHAREDSECRETBYTES)

static VALUE pq_run_key_check(int (*check)(const uint8_t *), VALUE key, size_t expected_len) {
    uint8_t *buffer;
    size_t copied_len = 0;
    int result;

    StringValue(key);
    if ((size_t)RSTRING_LEN(key) != expected_len) {
        return Qfalse;
    }

    buffer = pq_copy_ruby_string(key, &copied_len);
    result = check(buffer);
    pq_secure_wipe(buffer, copied_len);
    free(buffer);

    if (result == PQ_ERROR_NOMEM) {
        rb_raise(rb_eNoMemError, "Memory allocation failed");
    }

    return result == PQ_SUCCESS ? Qtrue : Qfalse;
}

#define PQ_DEFINE_RUBY_KEM(rb_name, pk_bytes, sk_bytes, ct_bytes, ss_bytes)                   \
    static VALUE pqcrypto_##rb_name##_keypair(VALUE self) {                                   \
        (void)self;                                                                           \
        return pq_run_kem_keypair(pq_##rb_name##_keypair_nogvl, pk_bytes, sk_bytes);          \
    }                                                                                         \
    static VALUE pqcrypto_##rb_name##_keypair_from_seed(VALUE self, VALUE seed) {             \
        (void)self;                                                                           \
        return pq_run_kem_keypair_from_seed(pq_##rb_name##_keypair_from_seed_nogvl, seed,     \
                                            pk_bytes, sk_bytes);                              \
    }                                                                                         \
    static VALUE pqcrypto_##rb_name##_encapsulate(VALUE self, VALUE public_key) {             \
        (void)self;                                                                           \
        return pq_run_kem_encapsulate(pq_##rb_name##_encapsulate_nogvl, public_key, pk_bytes, \
                                      ct_bytes, ss_bytes);                                    \
    }                                                                                         \
    static VALUE pqcrypto_##rb_name##_decapsulate(VALUE self, VALUE ciphertext,               \
                                                  VALUE secret_key) {                         \
        (void)self;                                                                           \
        return pq_run_kem_decapsulate(pq_##rb_name##_decapsulate_nogvl, ciphertext, ct_bytes, \
                                      secret_key, sk_bytes, ss_bytes);                        \
    }

#define PQ_DEFINE_RUBY_KEM_CHECK(rb_name, c_name)                               \
    static VALUE pqcrypto_##rb_name##_check_public_key(VALUE self, VALUE key) { \
        (void)self;                                                             \
        return pq_run_key_check(pq_##c_name##_check_public_key, key,            \
                                (size_t)c_name##_PUBLICKEYBYTES_VALUE);         \
    }                                                                           \
    static VALUE pqcrypto_##rb_name##_check_secret_key(VALUE self, VALUE key) { \
        (void)self;                                                             \
        return pq_run_key_check(pq_##c_name##_check_secret_key, key,            \
                                (size_t)c_name##_SECRETKEYBYTES_VALUE);         \
    }

#define mlkem_PUBLICKEYBYTES_VALUE     PQ_MLKEM_PUBLICKEYBYTES
#define mlkem_SECRETKEYBYTES_VALUE     PQ_MLKEM_SECRETKEYBYTES
#define mlkem512_PUBLICKEYBYTES_VALUE  MLKEM512_PUBLICKEYBYTES
#define mlkem512_SECRETKEYBYTES_VALUE  MLKEM512_SECRETKEYBYTES
#define mlkem1024_PUBLICKEYBYTES_VALUE MLKEM1024_PUBLICKEYBYTES
#define mlkem1024_SECRETKEYBYTES_VALUE MLKEM1024_SECRETKEYBYTES

PQ_KEM_KEYPAIR_NOGVL_VARIANTS(PQ_DEFINE_RUBY_KEM_CHECK)

#undef PQ_DEFINE_RUBY_KEM_CHECK

#define PQ_DEFINE_RUBY_MLDSA_CHECK_SK(rb_name, c_name, sk_bytes)                          \
    static VALUE pqcrypto_##rb_name##_check_secret_key(VALUE self, VALUE key) {           \
        (void)self;                                                                       \
        return pq_run_key_check(pq_##c_name##_check_secret_key, key, (size_t)(sk_bytes)); \
    }

PQ_DEFINE_RUBY_MLDSA_CHECK_SK(ml_dsa, mldsa, MLDSA65_SECRETKEYBYTES)
PQ_DEFINE_RUBY_MLDSA_CHECK_SK(ml_dsa_44, mldsa44, MLDSA44_SECRETKEYBYTES)
PQ_DEFINE_RUBY_MLDSA_CHECK_SK(ml_dsa_87, mldsa87, MLDSA87_SECRETKEYBYTES)

#undef PQ_DEFINE_RUBY_MLDSA_CHECK_SK

PQ_RUBY_KEM_VARIANTS(PQ_DEFINE_RUBY_KEM)

#undef PQ_DEFINE_RUBY_KEM

static VALUE pqcrypto_hybrid_kem_keypair(VALUE self) {
    (void)self;
    return pq_run_kem_keypair(pq_hybrid_kem_keypair_nogvl, PQ_HYBRID_PUBLICKEYBYTES,
                              PQ_HYBRID_SECRETKEYBYTES);
}

static VALUE pqcrypto_hybrid_kem_encapsulate(VALUE self, VALUE public_key) {
    (void)self;
    return pq_run_kem_encapsulate(pq_hybrid_kem_encapsulate_nogvl, public_key,
                                  PQ_HYBRID_PUBLICKEYBYTES, PQ_HYBRID_CIPHERTEXTBYTES,
                                  PQ_HYBRID_SHAREDSECRETBYTES);
}

static VALUE pqcrypto_hybrid_kem_expand_secret_key(VALUE self, VALUE secret_key) {
    (void)self;
    hybrid_expand_call_t call = {0};
    VALUE result;
    size_t copied_secret_key_len = 0;

    pq_validate_bytes_argument(secret_key, PQ_HYBRID_SECRETKEYBYTES, "hybrid secret key");

    call.secret_key = pq_copy_ruby_string(secret_key, &copied_secret_key_len);
    call.expanded_secret_key = pq_alloc_buffer(PQ_HYBRID_EXPANDED_SECRETKEYBYTES);

    rb_thread_call_without_gvl(pq_hybrid_kem_expand_secret_key_nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.secret_key, copied_secret_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.expanded_secret_key, PQ_HYBRID_EXPANDED_SECRETKEYBYTES);
        pq_raise_general_error(call.result);
    }

    result = pq_string_from_buffer(call.expanded_secret_key, PQ_HYBRID_EXPANDED_SECRETKEYBYTES);
    pq_wipe_and_free(call.expanded_secret_key, PQ_HYBRID_EXPANDED_SECRETKEYBYTES);
    return result;
}

static VALUE pqcrypto_hybrid_kem_expand_secret_key_object(VALUE self, VALUE secret_key) {
    (void)self;
    hybrid_expand_call_t call = {0};
    size_t copied_secret_key_len = 0;

    pq_validate_bytes_argument(secret_key, PQ_HYBRID_SECRETKEYBYTES, "hybrid secret key");

    hybrid_expanded_key_wrapper_t *wrapper;
    VALUE obj = TypedData_Make_Struct(rb_cObject, hybrid_expanded_key_wrapper_t,
                                      &hybrid_expanded_key_data_type, wrapper);
    memset(wrapper->expanded_secret_key, 0, sizeof(wrapper->expanded_secret_key));
    wrapper->x25519_private_pkey = NULL;

    call.secret_key = pq_copy_ruby_string(secret_key, &copied_secret_key_len);
    call.expanded_secret_key = wrapper->expanded_secret_key;

    rb_thread_call_without_gvl(pq_hybrid_kem_expand_secret_key_nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.secret_key, copied_secret_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_secure_wipe(wrapper->expanded_secret_key, sizeof(wrapper->expanded_secret_key));
        pq_raise_general_error(call.result);
    }

    const hybrid_expanded_secret_key_t *expanded =
        (const hybrid_expanded_secret_key_t *)wrapper->expanded_secret_key;
    wrapper->x25519_private_pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, NULL, expanded->x25519_sk, X25519_SECRETKEYBYTES);
    if (!wrapper->x25519_private_pkey) {
        pq_secure_wipe(wrapper->expanded_secret_key, sizeof(wrapper->expanded_secret_key));
        pq_raise_general_error(PQ_ERROR_OPENSSL);
    }

    return obj;
}

static VALUE pqcrypto_hybrid_kem_expanded_secret_key_wipe(VALUE self,
                                                          VALUE expanded_secret_key_obj) {
    (void)self;
    hybrid_expanded_key_wrapper_t *wrapper;

    TypedData_Get_Struct(expanded_secret_key_obj, hybrid_expanded_key_wrapper_t,
                         &hybrid_expanded_key_data_type, wrapper);
    if (!wrapper) {
        return Qnil;
    }

    pq_secure_wipe(wrapper->expanded_secret_key, sizeof(wrapper->expanded_secret_key));
    if (wrapper->x25519_private_pkey) {
        EVP_PKEY_free(wrapper->x25519_private_pkey);
        wrapper->x25519_private_pkey = NULL;
    }

    return Qnil;
}

static VALUE pqcrypto_hybrid_kem_decapsulate(VALUE self, VALUE ciphertext, VALUE secret_key) {
    (void)self;
    return pq_run_kem_decapsulate(pq_hybrid_kem_decapsulate_nogvl, ciphertext,
                                  PQ_HYBRID_CIPHERTEXTBYTES, secret_key, PQ_HYBRID_SECRETKEYBYTES,
                                  PQ_HYBRID_SHAREDSECRETBYTES);
}

static VALUE pqcrypto_hybrid_kem_decapsulate_expanded(VALUE self, VALUE ciphertext,
                                                      VALUE expanded_secret_key) {
    (void)self;
    return pq_run_kem_decapsulate(pq_hybrid_kem_decapsulate_expanded_nogvl, ciphertext,
                                  PQ_HYBRID_CIPHERTEXTBYTES, expanded_secret_key,
                                  PQ_HYBRID_EXPANDED_SECRETKEYBYTES, PQ_HYBRID_SHAREDSECRETBYTES);
}

static VALUE pq_hybrid_kem_decapsulate_expanded_object_run(VALUE arg) {
    hybrid_decapsulate_expanded_object_context_t *context =
        (hybrid_decapsulate_expanded_object_context_t *)arg;
    hybrid_decapsulate_expanded_pkey_call_t *call = &context->call;

    rb_thread_call_without_gvl(pq_hybrid_kem_decapsulate_expanded_pkey_nogvl, call, NULL, NULL);
    if (call->result != PQ_SUCCESS) {
        pq_raise_general_error(call->result);
    }
    return pq_string_from_buffer(call->shared_secret, PQ_HYBRID_SHAREDSECRETBYTES);
}

static VALUE pq_hybrid_kem_decapsulate_expanded_object_cleanup(VALUE arg) {
    hybrid_decapsulate_expanded_object_context_t *context =
        (hybrid_decapsulate_expanded_object_context_t *)arg;

    EVP_PKEY_free((EVP_PKEY *)context->call.x25519_private_pkey);
    pq_wipe_and_free(context->buffers, context->buffers_len);
    return Qnil;
}

static VALUE pqcrypto_hybrid_kem_decapsulate_expanded_object(VALUE self, VALUE ciphertext,
                                                             VALUE expanded_secret_key_obj) {
    (void)self;
    hybrid_decapsulate_expanded_object_context_t context = {0};
    hybrid_expanded_key_wrapper_t *wrapper;
    hybrid_decapsulate_expanded_pkey_call_t *call = &context.call;
    uint8_t *expanded_secret_key_copy;

    StringValue(ciphertext);
    pq_validate_bytes_argument(ciphertext, PQ_HYBRID_CIPHERTEXTBYTES, "ciphertext");
    wrapper = hybrid_expanded_key_unwrap(expanded_secret_key_obj);

    context.buffers_len =
        PQ_HYBRID_CIPHERTEXTBYTES + PQ_HYBRID_EXPANDED_SECRETKEYBYTES + PQ_HYBRID_SHAREDSECRETBYTES;
    context.buffers = pq_alloc_buffer(context.buffers_len);
    expanded_secret_key_copy = context.buffers + PQ_HYBRID_CIPHERTEXTBYTES;
    call->ciphertext = context.buffers;
    call->expanded_secret_key = expanded_secret_key_copy;
    call->shared_secret = expanded_secret_key_copy + PQ_HYBRID_EXPANDED_SECRETKEYBYTES;
    memcpy(context.buffers, RSTRING_PTR(ciphertext), PQ_HYBRID_CIPHERTEXTBYTES);
    memcpy(expanded_secret_key_copy, wrapper->expanded_secret_key,
           PQ_HYBRID_EXPANDED_SECRETKEYBYTES);

    if (EVP_PKEY_up_ref(wrapper->x25519_private_pkey) != 1) {
        pq_wipe_and_free(context.buffers, context.buffers_len);
        pq_raise_general_error(PQ_ERROR_OPENSSL);
    }
    call->x25519_private_pkey = wrapper->x25519_private_pkey;

    return rb_ensure(pq_hybrid_kem_decapsulate_expanded_object_run, (VALUE)&context,
                     pq_hybrid_kem_decapsulate_expanded_object_cleanup, (VALUE)&context);
}

static VALUE pqcrypto__test_ml_kem_keypair_from_seed(VALUE self, VALUE seed) {
    (void)self;
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 64) {
        rb_raise(rb_eArgError, "Deterministic ML-KEM test seed must be 64 bytes (FIPS 203 d||z)");
    }

    kem_keypair_call_t call = {0};
    size_t seed_len = 0;
    call.public_key = pq_alloc_buffer(PQ_MLKEM_PUBLICKEYBYTES);
    call.secret_key = pq_alloc_buffer(PQ_MLKEM_SECRETKEYBYTES);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(pq_testing_ml_kem_keypair_nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, PQ_MLKEM_SECRETKEYBYTES);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.public_key, PQ_MLKEM_PUBLICKEYBYTES));
    rb_ary_push(result, pq_string_from_buffer(call.secret_key, PQ_MLKEM_SECRETKEYBYTES));

    free(call.public_key);
    pq_wipe_and_free(call.secret_key, PQ_MLKEM_SECRETKEYBYTES);
    return result;
}

static VALUE pqcrypto__test_ml_kem_encapsulate_from_seed(VALUE self, VALUE public_key, VALUE seed) {
    (void)self;
    pq_validate_bytes_argument(public_key, PQ_MLKEM_PUBLICKEYBYTES, "public key");
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    kem_encapsulate_call_t call = {0};
    size_t public_key_len = 0;
    size_t seed_len = 0;
    call.public_key = pq_copy_ruby_string(public_key, &public_key_len);
    call.ciphertext = pq_alloc_buffer(PQ_MLKEM_CIPHERTEXTBYTES);
    call.shared_secret = pq_alloc_buffer(PQ_MLKEM_SHAREDSECRETBYTES);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(pq_testing_ml_kem_encapsulate_nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.public_key, public_key_len);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.shared_secret, PQ_MLKEM_SHAREDSECRETBYTES);
        free(call.ciphertext);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.ciphertext, PQ_MLKEM_CIPHERTEXTBYTES));
    rb_ary_push(result, pq_string_from_buffer(call.shared_secret, PQ_MLKEM_SHAREDSECRETBYTES));

    free(call.ciphertext);
    pq_wipe_and_free(call.shared_secret, PQ_MLKEM_SHAREDSECRETBYTES);
    return result;
}

static VALUE pq_run_test_kem_encapsulate_from_seed(void *(*nogvl)(void *), VALUE public_key,
                                                   VALUE seed, size_t public_key_len,
                                                   size_t ciphertext_len,
                                                   size_t shared_secret_len) {
    pq_validate_bytes_argument(public_key, public_key_len, "public key");
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    kem_encapsulate_call_t call = {0};
    size_t public_key_copy_len = 0;
    size_t seed_len = 0;
    call.public_key = pq_copy_ruby_string(public_key, &public_key_copy_len);
    call.ciphertext = pq_alloc_buffer(ciphertext_len);
    call.shared_secret = pq_alloc_buffer(shared_secret_len);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.public_key, public_key_copy_len);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.shared_secret, shared_secret_len);
        free(call.ciphertext);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.ciphertext, ciphertext_len));
    rb_ary_push(result, pq_string_from_buffer(call.shared_secret, shared_secret_len));

    free(call.ciphertext);
    pq_wipe_and_free(call.shared_secret, shared_secret_len);
    return result;
}

static VALUE pqcrypto__test_ml_kem_512_encapsulate_from_seed(VALUE self, VALUE public_key,
                                                             VALUE seed) {
    (void)self;
    return pq_run_test_kem_encapsulate_from_seed(
        pq_testing_ml_kem_512_encapsulate_nogvl, public_key, seed, MLKEM512_PUBLICKEYBYTES,
        MLKEM512_CIPHERTEXTBYTES, MLKEM512_SHAREDSECRETBYTES);
}

static VALUE pqcrypto__test_ml_kem_1024_encapsulate_from_seed(VALUE self, VALUE public_key,
                                                              VALUE seed) {
    (void)self;
    return pq_run_test_kem_encapsulate_from_seed(
        pq_testing_ml_kem_1024_encapsulate_nogvl, public_key, seed, MLKEM1024_PUBLICKEYBYTES,
        MLKEM1024_CIPHERTEXTBYTES, MLKEM1024_SHAREDSECRETBYTES);
}

static VALUE pqcrypto__test_sign_keypair_from_seed(VALUE self, VALUE seed) {
    (void)self;
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    sign_keypair_call_t call = {0};
    size_t seed_len = 0;
    call.public_key = pq_alloc_buffer(PQ_MLDSA_PUBLICKEYBYTES);
    call.secret_key = pq_alloc_buffer(PQ_MLDSA_SECRETKEYBYTES);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(pq_testing_sign_keypair_nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, PQ_MLDSA_SECRETKEYBYTES);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.public_key, PQ_MLDSA_PUBLICKEYBYTES));
    rb_ary_push(result, pq_string_from_buffer(call.secret_key, PQ_MLDSA_SECRETKEYBYTES));

    free(call.public_key);
    pq_wipe_and_free(call.secret_key, PQ_MLDSA_SECRETKEYBYTES);
    return result;
}

static VALUE pqcrypto__test_sign_from_seed(VALUE self, VALUE message, VALUE secret_key,
                                           VALUE seed) {
    (void)self;
    pq_validate_bytes_argument(secret_key, PQ_MLDSA_SECRETKEYBYTES, "secret key");
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    sign_call_t call = {0};
    size_t secret_key_len = 0;
    size_t seed_len = 0;
    call.secret_key = pq_copy_ruby_string(secret_key, &secret_key_len);
    call.signature_len = PQ_MLDSA_BYTES;
    call.signature = pq_alloc_buffer(PQ_MLDSA_BYTES);
    call.message = pq_copy_ruby_string(message, &call.message_len);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(pq_testing_sign_nogvl, &call, NULL, NULL);

    pq_free_buffer(call.message);
    pq_wipe_and_free((uint8_t *)call.secret_key, secret_key_len);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_free_buffer(call.signature);
        pq_raise_general_error(call.result);
    }

    VALUE result = pq_string_from_buffer(call.signature, call.signature_len);
    pq_free_buffer(call.signature);
    return result;
}

static VALUE pq_run_test_sign_keypair_from_seed(void *(*nogvl)(void *), VALUE seed,
                                                size_t public_key_len, size_t secret_key_len) {
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    sign_keypair_call_t call = {0};
    size_t seed_len = 0;
    call.public_key = pq_alloc_buffer(public_key_len);
    call.secret_key = pq_alloc_buffer(secret_key_len);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_wipe_and_free(call.secret_key, secret_key_len);
        free(call.public_key);
        pq_raise_general_error(call.result);
    }

    VALUE result = rb_ary_new2(2);
    rb_ary_push(result, pq_string_from_buffer(call.public_key, public_key_len));
    rb_ary_push(result, pq_string_from_buffer(call.secret_key, secret_key_len));

    free(call.public_key);
    pq_wipe_and_free(call.secret_key, secret_key_len);
    return result;
}

static VALUE pqcrypto__test_ml_dsa_44_keypair_from_seed(VALUE self, VALUE seed) {
    (void)self;
    return pq_run_test_sign_keypair_from_seed(pq_testing_mldsa_44_keypair_nogvl, seed,
                                              MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES);
}

static VALUE pqcrypto__test_ml_dsa_87_keypair_from_seed(VALUE self, VALUE seed) {
    (void)self;
    return pq_run_test_sign_keypair_from_seed(pq_testing_mldsa_87_keypair_nogvl, seed,
                                              MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES);
}

#define PQ_RUBY_MLDSA_KEYPAIR_FROM_SEED_VARIANTS(X)                                          \
    X(ml_dsa_44, mldsa_44_keypair_from_seed, MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES) \
    X(ml_dsa, mldsa_keypair_from_seed, PQ_MLDSA_PUBLICKEYBYTES, PQ_MLDSA_SECRETKEYBYTES)     \
    X(ml_dsa_87, mldsa_87_keypair_from_seed, MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES)

#define PQ_DEFINE_RUBY_MLDSA_KEYPAIR_FROM_SEED(rb_name, nogvl_suffix, pk_bytes, sk_bytes)    \
    static VALUE pqcrypto_##rb_name##_keypair_from_seed(VALUE self, VALUE seed) {            \
        (void)self;                                                                          \
        return pq_run_test_sign_keypair_from_seed(pq_##nogvl_suffix##_nogvl, seed, pk_bytes, \
                                                  sk_bytes);                                 \
    }

PQ_RUBY_MLDSA_KEYPAIR_FROM_SEED_VARIANTS(PQ_DEFINE_RUBY_MLDSA_KEYPAIR_FROM_SEED)

#undef PQ_DEFINE_RUBY_MLDSA_KEYPAIR_FROM_SEED

static VALUE pq_run_test_sign_from_seed(void *(*nogvl)(void *), VALUE message, VALUE secret_key,
                                        VALUE seed, size_t secret_key_len, size_t signature_len) {
    pq_validate_bytes_argument(secret_key, secret_key_len, "secret key");
    StringValue(seed);

    if ((size_t)RSTRING_LEN(seed) != 32) {
        rb_raise(rb_eArgError, "Deterministic test seed must be 32 bytes");
    }

    sign_call_t call = {0};
    size_t secret_key_copy_len = 0;
    size_t seed_len = 0;
    call.secret_key = pq_copy_ruby_string(secret_key, &secret_key_copy_len);
    call.signature_len = signature_len;
    call.signature = pq_alloc_buffer(signature_len);
    call.message = pq_copy_ruby_string(message, &call.message_len);
    call.seed = pq_copy_ruby_string(seed, &seed_len);
    call.seed_len = seed_len;

    rb_thread_call_without_gvl(nogvl, &call, NULL, NULL);

    pq_free_buffer(call.message);
    pq_wipe_and_free((uint8_t *)call.secret_key, secret_key_copy_len);
    pq_wipe_and_free((uint8_t *)call.seed, call.seed_len);

    if (call.result != PQ_SUCCESS) {
        pq_free_buffer(call.signature);
        pq_raise_general_error(call.result);
    }

    VALUE result = pq_string_from_buffer(call.signature, call.signature_len);
    pq_free_buffer(call.signature);
    return result;
}

static VALUE pqcrypto__test_ml_dsa_44_sign_from_seed(VALUE self, VALUE message, VALUE secret_key,
                                                     VALUE seed) {
    (void)self;
    return pq_run_test_sign_from_seed(pq_testing_mldsa_44_sign_nogvl, message, secret_key, seed,
                                      MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES);
}

static VALUE pqcrypto__test_ml_dsa_87_sign_from_seed(VALUE self, VALUE message, VALUE secret_key,
                                                     VALUE seed) {
    (void)self;
    return pq_run_test_sign_from_seed(pq_testing_mldsa_87_sign_nogvl, message, secret_key, seed,
                                      MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES);
}

#define PQ_DEFINE_RUBY_MLDSA_KEYPAIR(rb_name, nogvl_stem, pk_bytes, sk_bytes)    \
    static VALUE pqcrypto_##rb_name(VALUE self) {                                \
        (void)self;                                                              \
        return pq_run_sign_keypair(pq_##nogvl_stem##_nogvl, pk_bytes, sk_bytes); \
    }

PQ_DEFINE_RUBY_MLDSA_KEYPAIR(sign_keypair, sign_keypair, PQ_MLDSA_PUBLICKEYBYTES,
                             PQ_MLDSA_SECRETKEYBYTES)
PQ_DEFINE_RUBY_MLDSA_KEYPAIR(ml_dsa_44_keypair, mldsa_44_sign_keypair, MLDSA44_PUBLICKEYBYTES,
                             MLDSA44_SECRETKEYBYTES)
PQ_DEFINE_RUBY_MLDSA_KEYPAIR(ml_dsa_87_keypair, mldsa_87_sign_keypair, MLDSA87_PUBLICKEYBYTES,
                             MLDSA87_SECRETKEYBYTES)

#undef PQ_DEFINE_RUBY_MLDSA_KEYPAIR

static VALUE pq_run_sign(void *(*nogvl)(void *), VALUE message, VALUE secret_key, VALUE context,
                         size_t secret_key_len_expected, size_t signature_len_expected) {
    pq_validate_bytes_argument(secret_key, secret_key_len_expected, "secret key");
    StringValue(context);
    if (RSTRING_LEN(context) > 255) {
        rb_raise(rb_eArgError, "ML-DSA context length must be <= 255 bytes");
    }

    sign_call_t call = {0};
    size_t secret_key_len = 0;
    size_t context_len = 0;
    call.secret_key = pq_copy_ruby_string(secret_key, &secret_key_len);
    call.signature_len = signature_len_expected;
    call.signature = pq_alloc_buffer(signature_len_expected);
    call.message = pq_copy_ruby_string(message, &call.message_len);
    call.context = pq_copy_ruby_string(context, &context_len);
    call.context_len = context_len;

    rb_nogvl(nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);

    pq_free_buffer(call.message);
    pq_free_buffer(call.context);
    pq_wipe_and_free((uint8_t *)call.secret_key, secret_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_free_buffer(call.signature);
        pq_raise_general_error(call.result);
    }

    VALUE result = pq_string_from_buffer(call.signature, call.signature_len);
    pq_free_buffer(call.signature);
    return result;
}

#define PQ_DEFINE_RUBY_MLDSA_SIGN(rb_name, nogvl_stem, sk_bytes, sig_bytes)                 \
    static VALUE pqcrypto_##rb_name(int argc, VALUE *argv, VALUE self) {                    \
        (void)self;                                                                         \
        VALUE message, secret_key, context;                                                 \
        rb_scan_args(argc, argv, "21", &message, &secret_key, &context);                    \
        if (NIL_P(context)) {                                                               \
            context = rb_str_new("", 0);                                                    \
        }                                                                                   \
        return pq_run_sign(pq_##nogvl_stem##_nogvl, message, secret_key, context, sk_bytes, \
                           sig_bytes);                                                      \
    }

PQ_DEFINE_RUBY_MLDSA_SIGN(sign, sign, PQ_MLDSA_SECRETKEYBYTES, PQ_MLDSA_BYTES)
PQ_DEFINE_RUBY_MLDSA_SIGN(ml_dsa_44_sign, mldsa_44_sign, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES)
PQ_DEFINE_RUBY_MLDSA_SIGN(ml_dsa_87_sign, mldsa_87_sign, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES)

#undef PQ_DEFINE_RUBY_MLDSA_SIGN

static VALUE pq_run_verify(void *(*nogvl)(void *), VALUE message, VALUE signature, VALUE public_key,
                           VALUE context, size_t public_key_len_expected,
                           size_t signature_len_expected) {
    StringValue(signature);
    pq_validate_bytes_argument(public_key, public_key_len_expected, "public key");
    StringValue(context);
    if (RSTRING_LEN(context) > 255) {
        rb_raise(rb_eArgError, "ML-DSA context length must be <= 255 bytes");
    }

    if ((size_t)RSTRING_LEN(signature) != signature_len_expected) {
        return Qfalse;
    }

    verify_call_t call = {0};
    size_t public_key_len = 0;
    size_t signature_len = 0;
    size_t context_len = 0;
    call.public_key = pq_copy_ruby_string(public_key, &public_key_len);
    call.signature = pq_copy_ruby_string(signature, &signature_len);
    call.signature_len = signature_len;
    call.message = pq_copy_ruby_string(message, &call.message_len);
    call.context = pq_copy_ruby_string(context, &context_len);
    call.context_len = context_len;

    rb_nogvl(nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);

    pq_free_buffer(call.message);
    pq_free_buffer(call.context);
    pq_free_buffer((uint8_t *)call.public_key);
    pq_free_buffer((uint8_t *)call.signature);

    if (call.result == PQ_SUCCESS) {
        return Qtrue;
    }
    if (call.result == PQ_ERROR_VERIFY) {
        return Qfalse;
    }
    pq_raise_general_error(call.result);
}

#define PQ_DEFINE_RUBY_MLDSA_VERIFY(rb_name, nogvl_stem, pk_bytes, sig_bytes)                  \
    static VALUE pqcrypto_##rb_name(int argc, VALUE *argv, VALUE self) {                       \
        (void)self;                                                                            \
        VALUE message, signature, public_key, context;                                         \
        rb_scan_args(argc, argv, "31", &message, &signature, &public_key, &context);           \
        if (NIL_P(context)) {                                                                  \
            context = rb_str_new("", 0);                                                       \
        }                                                                                      \
        return pq_run_verify(pq_##nogvl_stem##_nogvl, message, signature, public_key, context, \
                             pk_bytes, sig_bytes);                                             \
    }

PQ_DEFINE_RUBY_MLDSA_VERIFY(verify, verify, PQ_MLDSA_PUBLICKEYBYTES, PQ_MLDSA_BYTES)
PQ_DEFINE_RUBY_MLDSA_VERIFY(ml_dsa_44_verify, mldsa_44_verify, MLDSA44_PUBLICKEYBYTES,
                            MLDSA44_BYTES)
PQ_DEFINE_RUBY_MLDSA_VERIFY(ml_dsa_87_verify, mldsa_87_verify, MLDSA87_PUBLICKEYBYTES,
                            MLDSA87_BYTES)

#undef PQ_DEFINE_RUBY_MLDSA_VERIFY

static VALUE pqcrypto_ct_equals(VALUE self, VALUE a, VALUE b) {
    (void)self;
    StringValue(a);
    StringValue(b);
    if (RSTRING_LEN(a) != RSTRING_LEN(b)) {
        return Qfalse;
    }
    if (RSTRING_LEN(a) == 0) {
        return Qtrue;
    }
    if (CRYPTO_memcmp(RSTRING_PTR(a), RSTRING_PTR(b), (size_t)RSTRING_LEN(a)) == 0) {
        return Qtrue;
    }
    return Qfalse;
}

static VALUE pqcrypto_secure_wipe(VALUE self, VALUE str) {
    (void)self;
    StringValue(str);
    rb_str_modify(str);
    pq_secure_wipe((uint8_t *)RSTRING_PTR(str), (size_t)RSTRING_LEN(str));
    return Qnil;
}

static VALUE pqcrypto_version(VALUE self) {
    (void)self;
    return rb_str_new_cstr(pq_version());
}

typedef struct {
    void *builder;
    atomic_bool busy;
} mu_builder_wrapper_t;

typedef struct {
    int result;
    void *builder;
    const uint8_t *chunk;
    size_t chunk_len;
} mu_absorb_call_t;

typedef struct {
    int result;
    void *builder;
    uint8_t *mu_out;
} mu_finalize_call_t;

typedef struct {
    int result;
    uint8_t *signature;
    size_t signature_len;
    const uint8_t *mu;
    const uint8_t *secret_key;
    pq_mldsa_signature_extmu_fn signature_extmu;
} sign_mu_call_t;

typedef struct {
    int result;
    const uint8_t *signature;
    size_t signature_len;
    const uint8_t *mu;
    const uint8_t *public_key;
    size_t expected_signature_len;
    pq_mldsa_verify_extmu_fn verify_extmu;
} verify_mu_call_t;

static void mu_builder_wrapper_free(void *ptr) {
    mu_builder_wrapper_t *wrapper = (mu_builder_wrapper_t *)ptr;
    if (wrapper == NULL) {
        return;
    }
    if (wrapper->builder != NULL) {
        pq_mu_builder_release(wrapper->builder);
        wrapper->builder = NULL;
    }
    xfree(wrapper);
}

static size_t mu_builder_wrapper_size(const void *ptr) {
    (void)ptr;
    return sizeof(mu_builder_wrapper_t);
}

static const rb_data_type_t mu_builder_data_type = {
    .wrap_struct_name = "PQCrypto::MLDSA::MuBuilder",
    .function =
        {
            .dmark = NULL,
            .dfree = mu_builder_wrapper_free,
            .dsize = mu_builder_wrapper_size,
            .dcompact = NULL,
            .reserved = {NULL},
        },
    .parent = NULL,
    .data = NULL,
    .flags = RUBY_TYPED_FREE_IMMEDIATELY,
};

static mu_builder_wrapper_t *mu_builder_lock(VALUE obj) {
    mu_builder_wrapper_t *wrapper;
    TypedData_Get_Struct(obj, mu_builder_wrapper_t, &mu_builder_data_type, wrapper);
    if (wrapper == NULL) {
        rb_raise(ePQCryptoError, "mu builder is unavailable");
    }
    if (atomic_exchange_explicit(&wrapper->busy, true, memory_order_acquire)) {
        rb_raise(ePQCryptoError, "mu builder is busy");
    }
    return wrapper;
}

static void mu_builder_unlock(mu_builder_wrapper_t *wrapper) {
    atomic_store_explicit(&wrapper->busy, false, memory_order_release);
}

static void mu_builder_require_active(mu_builder_wrapper_t *wrapper) {
    if (wrapper->builder == NULL) {
        mu_builder_unlock(wrapper);
        rb_raise(ePQCryptoError, "mu builder used after release");
    }
}

static VALUE pqcrypto__native_mldsa_extract_tr(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE algorithm = ID2SYM(rb_intern("ml_dsa_65"));
    VALUE secret_key;
    if (argc == 1) {
        secret_key = argv[0];
    } else if (argc == 2) {
        algorithm = argv[0];
        secret_key = argv[1];
    } else {
        rb_raise(rb_eArgError, "wrong number of arguments (given %d, expected 1..2)", argc);
    }

    const pq_mldsa_profile_t *profile = pq_mldsa_profile_from_value(algorithm);
    pq_validate_bytes_argument(secret_key, profile->secret_key_len, "secret key");

    uint8_t tr[PQ_MLDSA_TRBYTES];
    int rc = pq_mldsa_extract_tr_from_secret_key(tr, (const uint8_t *)RSTRING_PTR(secret_key),
                                                 profile->public_key_len, profile->pk_from_sk);
    if (rc != PQ_SUCCESS) {
        pq_secure_wipe(tr, sizeof(tr));
        pq_raise_general_error(rc);
    }
    VALUE result = pq_string_from_buffer(tr, sizeof(tr));
    pq_secure_wipe(tr, sizeof(tr));
    return result;
}

static VALUE pqcrypto__native_mldsa_compute_tr(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE algorithm = ID2SYM(rb_intern("ml_dsa_65"));
    VALUE public_key;
    if (argc == 1) {
        public_key = argv[0];
    } else if (argc == 2) {
        algorithm = argv[0];
        public_key = argv[1];
    } else {
        rb_raise(rb_eArgError, "wrong number of arguments (given %d, expected 1..2)", argc);
    }

    const pq_mldsa_profile_t *profile = pq_mldsa_profile_from_value(algorithm);
    pq_validate_bytes_argument(public_key, profile->public_key_len, "public key");

    uint8_t tr[PQ_MLDSA_TRBYTES];
    int rc = pq_mldsa_compute_tr_from_public_key(tr, (const uint8_t *)RSTRING_PTR(public_key),
                                                 profile->public_key_len);
    if (rc != PQ_SUCCESS) {
        pq_raise_general_error(rc);
    }
    return pq_string_from_buffer(tr, sizeof(tr));
}

static VALUE pqcrypto__native_mldsa_mu_builder_new(VALUE self, VALUE tr, VALUE ctx) {
    (void)self;
    pq_validate_bytes_argument(tr, PQ_MLDSA_TRBYTES, "tr");
    StringValue(ctx);

    size_t ctxlen = (size_t)RSTRING_LEN(ctx);
    if (ctxlen > 255) {
        rb_raise(rb_eArgError, "ML-DSA context length must be <= 255 bytes");
    }

    void *builder = pq_mu_builder_new();
    if (builder == NULL) {
        rb_raise(rb_eNoMemError, "Memory allocation failed (mu builder)");
    }

    int rc = pq_mu_builder_init(builder, (const uint8_t *)RSTRING_PTR(tr),
                                (const uint8_t *)RSTRING_PTR(ctx), ctxlen);
    if (rc != PQ_SUCCESS) {
        pq_mu_builder_release(builder);
        pq_raise_general_error(rc);
    }

    mu_builder_wrapper_t *wrapper;
    VALUE obj =
        TypedData_Make_Struct(rb_cObject, mu_builder_wrapper_t, &mu_builder_data_type, wrapper);
    wrapper->builder = builder;
    atomic_init(&wrapper->busy, false);
    return obj;
}

static void *pq_mu_absorb_nogvl(void *arg) {
    mu_absorb_call_t *call = (mu_absorb_call_t *)arg;
    call->result = pq_mu_builder_absorb(call->builder, call->chunk, call->chunk_len);
    return NULL;
}

static VALUE pqcrypto__native_mldsa_mu_builder_update(VALUE self, VALUE builder_obj, VALUE chunk) {
    (void)self;
    StringValue(chunk);

    size_t chunk_len = (size_t)RSTRING_LEN(chunk);
    mu_builder_wrapper_t *wrapper = mu_builder_lock(builder_obj);
    mu_builder_require_active(wrapper);
    if (chunk_len == 0) {
        mu_builder_unlock(wrapper);
        return Qnil;
    }

    if (chunk_len < PQ_MU_ABSORB_NOGVL_MIN_BYTES) {
        int rc =
            pq_mu_builder_absorb(wrapper->builder, (const uint8_t *)RSTRING_PTR(chunk), chunk_len);
        mu_builder_unlock(wrapper);
        if (rc != PQ_SUCCESS) {
            pq_raise_general_error(rc);
        }
        return Qnil;
    }

    uint8_t *copy = malloc(chunk_len);
    if (copy == NULL) {
        mu_builder_unlock(wrapper);
        rb_raise(rb_eNoMemError, "Memory allocation failed");
    }
    memcpy(copy, RSTRING_PTR(chunk), chunk_len);

    mu_absorb_call_t call = {0};
    call.builder = wrapper->builder;
    call.chunk = copy;
    call.chunk_len = chunk_len;

    rb_nogvl(pq_mu_absorb_nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);
    RB_GC_GUARD(builder_obj);
    free(copy);
    mu_builder_unlock(wrapper);

    if (call.result != PQ_SUCCESS) {
        pq_raise_general_error(call.result);
    }
    return Qnil;
}

static void *pq_mu_finalize_nogvl(void *arg) {
    mu_finalize_call_t *call = (mu_finalize_call_t *)arg;
    call->result = pq_mu_builder_finalize(call->builder, call->mu_out);
    return NULL;
}

static VALUE pqcrypto__native_mldsa_mu_builder_finalize(VALUE self, VALUE builder_obj) {
    (void)self;
    mu_builder_wrapper_t *wrapper = mu_builder_lock(builder_obj);
    mu_builder_require_active(wrapper);

    uint8_t mu[PQ_MLDSA_MUBYTES];

    mu_finalize_call_t call = {0};
    call.builder = wrapper->builder;
    call.mu_out = mu;

    rb_nogvl(pq_mu_finalize_nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);
    RB_GC_GUARD(builder_obj);

    wrapper->builder = NULL;
    mu_builder_unlock(wrapper);

    if (call.result != PQ_SUCCESS) {
        pq_secure_wipe(mu, sizeof(mu));
        pq_raise_general_error(call.result);
    }

    VALUE result = pq_string_from_buffer(mu, sizeof(mu));
    pq_secure_wipe(mu, sizeof(mu));
    return result;
}

static VALUE pqcrypto__native_mldsa_mu_builder_release(VALUE self, VALUE builder_obj) {
    (void)self;
    mu_builder_wrapper_t *wrapper = mu_builder_lock(builder_obj);
    if (wrapper->builder != NULL) {
        pq_mu_builder_release(wrapper->builder);
        wrapper->builder = NULL;
    }
    mu_builder_unlock(wrapper);
    return Qnil;
}

static void *pq_sign_mu_nogvl(void *arg) {
    sign_mu_call_t *call = (sign_mu_call_t *)arg;
    call->result = pq_sign_mu(call->signature, &call->signature_len, call->mu, call->secret_key,
                              call->signature_extmu);
    return NULL;
}

static VALUE pqcrypto__native_mldsa_sign_mu(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE algorithm = ID2SYM(rb_intern("ml_dsa_65"));
    VALUE mu, secret_key;
    if (argc == 2) {
        mu = argv[0];
        secret_key = argv[1];
    } else if (argc == 3) {
        algorithm = argv[0];
        mu = argv[1];
        secret_key = argv[2];
    } else {
        rb_raise(rb_eArgError, "wrong number of arguments (given %d, expected 2..3)", argc);
    }

    const pq_mldsa_profile_t *profile = pq_mldsa_profile_from_value(algorithm);
    pq_validate_bytes_argument(mu, PQ_MLDSA_MUBYTES, "mu");
    pq_validate_bytes_argument(secret_key, profile->secret_key_len, "secret key");

    sign_mu_call_t call = {0};
    size_t secret_key_len = 0;
    size_t mu_len = 0;
    uint8_t *mu_copy = pq_copy_ruby_string(mu, &mu_len);
    uint8_t *sk_copy = pq_copy_ruby_string(secret_key, &secret_key_len);

    call.mu = mu_copy;
    call.secret_key = sk_copy;
    call.signature_extmu = profile->signature_extmu;
    call.signature_len = profile->signature_len;
    call.signature = pq_alloc_buffer(profile->signature_len);

    rb_nogvl(pq_sign_mu_nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);

    pq_wipe_and_free(mu_copy, mu_len);
    pq_wipe_and_free(sk_copy, secret_key_len);

    if (call.result != PQ_SUCCESS) {
        pq_free_buffer(call.signature);
        pq_raise_general_error(call.result);
    }

    VALUE result = pq_string_from_buffer(call.signature, call.signature_len);
    pq_free_buffer(call.signature);
    return result;
}

static void *pq_verify_mu_nogvl(void *arg) {
    verify_mu_call_t *call = (verify_mu_call_t *)arg;
    call->result = pq_verify_mu(call->signature, call->signature_len, call->mu, call->public_key,
                                call->expected_signature_len, call->verify_extmu);
    return NULL;
}

static VALUE pqcrypto__native_mldsa_verify_mu(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE algorithm = ID2SYM(rb_intern("ml_dsa_65"));
    VALUE mu, signature, public_key;
    if (argc == 3) {
        mu = argv[0];
        signature = argv[1];
        public_key = argv[2];
    } else if (argc == 4) {
        algorithm = argv[0];
        mu = argv[1];
        signature = argv[2];
        public_key = argv[3];
    } else {
        rb_raise(rb_eArgError, "wrong number of arguments (given %d, expected 3..4)", argc);
    }

    const pq_mldsa_profile_t *profile = pq_mldsa_profile_from_value(algorithm);
    StringValue(signature);
    pq_validate_bytes_argument(mu, PQ_MLDSA_MUBYTES, "mu");
    pq_validate_bytes_argument(public_key, profile->public_key_len, "public key");

    verify_mu_call_t call = {0};
    size_t public_key_len = 0;
    size_t signature_len = 0;
    size_t mu_len = 0;
    uint8_t *mu_copy = pq_copy_ruby_string(mu, &mu_len);
    uint8_t *pk_copy = pq_copy_ruby_string(public_key, &public_key_len);
    uint8_t *sig_copy = pq_copy_ruby_string(signature, &signature_len);

    call.mu = mu_copy;
    call.public_key = pk_copy;
    call.signature = sig_copy;
    call.signature_len = signature_len;
    call.expected_signature_len = profile->signature_len;
    call.verify_extmu = profile->verify_extmu;

    rb_nogvl(pq_verify_mu_nogvl, &call, NULL, NULL, PQ_RB_NOGVL_OFFLOAD_SAFE);
    pq_wipe_and_free(mu_copy, mu_len);
    pq_free_buffer(pk_copy);
    pq_free_buffer(sig_copy);

    if (call.result == PQ_SUCCESS) {
        return Qtrue;
    }
    if (call.result == PQ_ERROR_VERIFY) {
        return Qfalse;
    }
    pq_raise_general_error(call.result);
}

static VALUE pqcrypto_pkcs8_private_key_info_to_der(VALUE self, VALUE oid_text, VALUE private_key) {
    (void)self;
    const char *oid;
    uint8_t *out = NULL;
    size_t out_len = 0;
    VALUE result;
    int ret;

    StringValue(oid_text);
    StringValue(private_key);
    oid = StringValueCStr(oid_text);
    ret = pq_pkcs8_private_key_info_to_der(&out, &out_len, oid,
                                           (const uint8_t *)RSTRING_PTR(private_key),
                                           (size_t)RSTRING_LEN(private_key));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);
    result = pq_string_from_buffer(out, out_len);
    pq_wipe_and_free(out, out_len);
    return result;
}

static VALUE pqcrypto_pkcs8_private_key_info_from_der(VALUE self, VALUE der) {
    (void)self;
    char *oid_text = NULL;
    uint8_t *private_key = NULL;
    size_t private_key_len = 0;
    VALUE result;
    int ret;

    StringValue(der);
    ret = pq_pkcs8_private_key_info_from_der(&oid_text, &private_key, &private_key_len,
                                             (const uint8_t *)RSTRING_PTR(der),
                                             (size_t)RSTRING_LEN(der));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);

    result = rb_ary_new_capa(2);
    rb_ary_push(result, rb_str_new_cstr(oid_text));
    rb_ary_push(result, pq_string_from_buffer(private_key, private_key_len));
    free(oid_text);
    pq_wipe_and_free(private_key, private_key_len);
    return result;
}

static VALUE pqcrypto_pkcs8_encrypt_der(VALUE self, VALUE der, VALUE passphrase,
                                        VALUE iterations_value) {
    (void)self;
    uint8_t *out = NULL;
    size_t out_len = 0;
    int iterations;
    VALUE result;
    int ret;

    StringValue(der);
    StringValue(passphrase);
    iterations = NUM2INT(iterations_value);
    ret = pq_pkcs8_encrypt_private_key_info_der(&out, &out_len, (const uint8_t *)RSTRING_PTR(der),
                                                (size_t)RSTRING_LEN(der), RSTRING_PTR(passphrase),
                                                (size_t)RSTRING_LEN(passphrase), iterations);
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);
    result = pq_string_from_buffer(out, out_len);
    pq_wipe_and_free(out, out_len);
    return result;
}

static VALUE pqcrypto_pkcs8_decrypt_der(VALUE self, VALUE der, VALUE passphrase) {
    (void)self;
    uint8_t *out = NULL;
    size_t out_len = 0;
    VALUE result;
    int ret;

    StringValue(der);
    StringValue(passphrase);
    ret = pq_pkcs8_decrypt_private_key_info_der(&out, &out_len, (const uint8_t *)RSTRING_PTR(der),
                                                (size_t)RSTRING_LEN(der), RSTRING_PTR(passphrase),
                                                (size_t)RSTRING_LEN(passphrase));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);
    result = pq_string_from_buffer(out, out_len);
    pq_wipe_and_free(out, out_len);
    return result;
}

static VALUE pqcrypto_pkcs8_encrypted_der_p(VALUE self, VALUE der) {
    (void)self;
    StringValue(der);
    return pq_pkcs8_der_is_encrypted_private_key_info((const uint8_t *)RSTRING_PTR(der),
                                                      (size_t)RSTRING_LEN(der))
               ? Qtrue
               : Qfalse;
}

static VALUE pqcrypto_pkcs8_der_to_pem(VALUE self, VALUE der, VALUE encrypted_value) {
    (void)self;
    char *pem = NULL;
    size_t pem_len = 0;
    VALUE result;
    int ret;

    StringValue(der);
    ret = pq_pkcs8_der_to_pem(&pem, &pem_len, (const uint8_t *)RSTRING_PTR(der),
                              (size_t)RSTRING_LEN(der), RTEST(encrypted_value) ? 1 : 0);
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);
    result = rb_str_new(pem, (long)pem_len);
    pq_secure_wipe(pem, pem_len);
    free(pem);
    return result;
}

static VALUE pqcrypto_pkcs8_pem_to_der(VALUE self, VALUE pem) {
    (void)self;
    uint8_t *der = NULL;
    size_t der_len = 0;
    int encrypted = 0;
    VALUE result;
    int ret;

    StringValue(pem);
    ret =
        pq_pkcs8_pem_to_der(&der, &der_len, &encrypted, RSTRING_PTR(pem), (size_t)RSTRING_LEN(pem));
    if (ret != PQ_SUCCESS)
        pq_raise_general_error(ret);
    result = rb_ary_new_capa(2);
    rb_ary_push(result, encrypted ? Qtrue : Qfalse);
    rb_ary_push(result, pq_string_from_buffer(der, der_len));
    pq_wipe_and_free(der, der_len);
    return result;
}

static void define_constants(void) {
    rb_define_const(mPQCrypto, "ML_KEM_512_PUBLIC_KEY_BYTES", INT2NUM(MLKEM512_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_512_SECRET_KEY_BYTES", INT2NUM(MLKEM512_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_512_CIPHERTEXT_BYTES", INT2NUM(MLKEM512_CIPHERTEXTBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_512_SHARED_SECRET_BYTES",
                    INT2NUM(MLKEM512_SHAREDSECRETBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_PUBLIC_KEY_BYTES", INT2NUM(PQ_MLKEM_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_SECRET_KEY_BYTES", INT2NUM(PQ_MLKEM_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_CIPHERTEXT_BYTES", INT2NUM(PQ_MLKEM_CIPHERTEXTBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_SHARED_SECRET_BYTES", INT2NUM(PQ_MLKEM_SHAREDSECRETBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_1024_PUBLIC_KEY_BYTES", INT2NUM(MLKEM1024_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_1024_SECRET_KEY_BYTES", INT2NUM(MLKEM1024_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_1024_CIPHERTEXT_BYTES", INT2NUM(MLKEM1024_CIPHERTEXTBYTES));
    rb_define_const(mPQCrypto, "ML_KEM_1024_SHARED_SECRET_BYTES",
                    INT2NUM(MLKEM1024_SHAREDSECRETBYTES));
    rb_define_const(mPQCrypto, "HYBRID_KEM_PUBLIC_KEY_BYTES", INT2NUM(PQ_HYBRID_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "HYBRID_KEM_SECRET_KEY_BYTES", INT2NUM(PQ_HYBRID_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "HYBRID_KEM_CIPHERTEXT_BYTES", INT2NUM(PQ_HYBRID_CIPHERTEXTBYTES));
    rb_define_const(mPQCrypto, "HYBRID_KEM_SHARED_SECRET_BYTES",
                    INT2NUM(PQ_HYBRID_SHAREDSECRETBYTES));
    rb_define_const(mPQCrypto, "SIGN_44_PUBLIC_KEY_BYTES", INT2NUM(MLDSA44_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_44_SECRET_KEY_BYTES", INT2NUM(MLDSA44_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_44_BYTES", INT2NUM(MLDSA44_BYTES));
    rb_define_const(mPQCrypto, "SIGN_PUBLIC_KEY_BYTES", INT2NUM(PQ_MLDSA_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_SECRET_KEY_BYTES", INT2NUM(PQ_MLDSA_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_BYTES", INT2NUM(PQ_MLDSA_BYTES));
    rb_define_const(mPQCrypto, "SIGN_87_PUBLIC_KEY_BYTES", INT2NUM(MLDSA87_PUBLICKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_87_SECRET_KEY_BYTES", INT2NUM(MLDSA87_SECRETKEYBYTES));
    rb_define_const(mPQCrypto, "SIGN_87_BYTES", INT2NUM(MLDSA87_BYTES));
}

static VALUE pqcrypto_public_key_to_pqc_container_der(VALUE self, VALUE algorithm,
                                                      VALUE key_bytes) {
    (void)self;
    return pq_export_container_der(algorithm, key_bytes, pq_public_key_to_pqc_container_der);
}

static VALUE pqcrypto_public_key_to_pqc_container_pem(VALUE self, VALUE algorithm,
                                                      VALUE key_bytes) {
    (void)self;
    return pq_export_container_pem(algorithm, key_bytes, pq_public_key_to_pqc_container_pem);
}

static VALUE pqcrypto_secret_key_to_pqc_container_der(VALUE self, VALUE algorithm,
                                                      VALUE key_bytes) {
    (void)self;
    return pq_export_container_der(algorithm, key_bytes, pq_secret_key_to_pqc_container_der);
}

static VALUE pqcrypto_secret_key_to_pqc_container_pem(VALUE self, VALUE algorithm,
                                                      VALUE key_bytes) {
    (void)self;
    return pq_export_container_pem(algorithm, key_bytes, pq_secret_key_to_pqc_container_pem);
}

static VALUE pqcrypto_public_key_from_pqc_container_der(VALUE self, VALUE der) {
    (void)self;
    return pq_import_container_der(der, pq_public_key_from_pqc_container_der);
}

static VALUE pqcrypto_public_key_from_pqc_container_pem(VALUE self, VALUE pem) {
    (void)self;
    return pq_import_container_pem(pem, pq_public_key_from_pqc_container_pem);
}

static VALUE pqcrypto_secret_key_from_pqc_container_der(VALUE self, VALUE der) {
    (void)self;
    return pq_import_container_der(der, pq_secret_key_from_pqc_container_der);
}

static VALUE pqcrypto_secret_key_from_pqc_container_pem(VALUE self, VALUE pem) {
    (void)self;
    return pq_import_container_pem(pem, pq_secret_key_from_pqc_container_pem);
}

void Init_pqcrypto_secure(void) {
    mPQCrypto = rb_define_module("PQCrypto");
    pq_init_algorithm_ids();
    ePQCryptoError = rb_define_class_under(mPQCrypto, "Error", rb_eStandardError);

    ePQCryptoVerificationError =
        rb_define_class_under(mPQCrypto, "VerificationError", ePQCryptoError);

    rb_define_module_function(mPQCrypto, "__test_ml_kem_keypair_from_seed",
                              pqcrypto__test_ml_kem_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "__test_ml_kem_encapsulate_from_seed",
                              pqcrypto__test_ml_kem_encapsulate_from_seed, 2);
    rb_define_module_function(mPQCrypto, "__test_ml_kem_512_encapsulate_from_seed",
                              pqcrypto__test_ml_kem_512_encapsulate_from_seed, 2);
    rb_define_module_function(mPQCrypto, "__test_ml_kem_1024_encapsulate_from_seed",
                              pqcrypto__test_ml_kem_1024_encapsulate_from_seed, 2);
    rb_define_module_function(mPQCrypto, "__test_sign_keypair_from_seed",
                              pqcrypto__test_sign_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "__test_ml_dsa_44_keypair_from_seed",
                              pqcrypto__test_ml_dsa_44_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "__test_ml_dsa_87_keypair_from_seed",
                              pqcrypto__test_ml_dsa_87_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "__test_sign_from_seed", pqcrypto__test_sign_from_seed, 3);
    rb_define_module_function(mPQCrypto, "__test_ml_dsa_44_sign_from_seed",
                              pqcrypto__test_ml_dsa_44_sign_from_seed, 3);
    rb_define_module_function(mPQCrypto, "__test_ml_dsa_87_sign_from_seed",
                              pqcrypto__test_ml_dsa_87_sign_from_seed, 3);
    rb_define_module_function(mPQCrypto, "ml_kem_keypair", pqcrypto_ml_kem_keypair, 0);
    rb_define_module_function(mPQCrypto, "ml_kem_keypair_from_seed",
                              pqcrypto_ml_kem_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_encapsulate", pqcrypto_ml_kem_encapsulate, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_decapsulate", pqcrypto_ml_kem_decapsulate, 2);
    rb_define_module_function(mPQCrypto, "ml_kem_512_keypair", pqcrypto_ml_kem_512_keypair, 0);
    rb_define_module_function(mPQCrypto, "ml_kem_512_keypair_from_seed",
                              pqcrypto_ml_kem_512_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_512_encapsulate", pqcrypto_ml_kem_512_encapsulate,
                              1);
    rb_define_module_function(mPQCrypto, "ml_kem_512_decapsulate", pqcrypto_ml_kem_512_decapsulate,
                              2);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_keypair", pqcrypto_ml_kem_1024_keypair, 0);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_keypair_from_seed",
                              pqcrypto_ml_kem_1024_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_encapsulate",
                              pqcrypto_ml_kem_1024_encapsulate, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_decapsulate",
                              pqcrypto_ml_kem_1024_decapsulate, 2);
    rb_define_module_function(mPQCrypto, "ml_kem_check_public_key",
                              pqcrypto_ml_kem_check_public_key, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_check_secret_key",
                              pqcrypto_ml_kem_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_512_check_public_key",
                              pqcrypto_ml_kem_512_check_public_key, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_512_check_secret_key",
                              pqcrypto_ml_kem_512_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_check_public_key",
                              pqcrypto_ml_kem_1024_check_public_key, 1);
    rb_define_module_function(mPQCrypto, "ml_kem_1024_check_secret_key",
                              pqcrypto_ml_kem_1024_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_check_secret_key",
                              pqcrypto_ml_dsa_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_44_check_secret_key",
                              pqcrypto_ml_dsa_44_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_87_check_secret_key",
                              pqcrypto_ml_dsa_87_check_secret_key, 1);
    rb_define_module_function(mPQCrypto, "hybrid_kem_keypair", pqcrypto_hybrid_kem_keypair, 0);
    rb_define_module_function(mPQCrypto, "hybrid_kem_encapsulate", pqcrypto_hybrid_kem_encapsulate,
                              1);
    rb_define_module_function(mPQCrypto, "hybrid_kem_expand_secret_key",
                              pqcrypto_hybrid_kem_expand_secret_key, 1);
    rb_define_module_function(mPQCrypto, "hybrid_kem_expand_secret_key_object",
                              pqcrypto_hybrid_kem_expand_secret_key_object, 1);
    rb_define_module_function(mPQCrypto, "hybrid_kem_expanded_secret_key_wipe",
                              pqcrypto_hybrid_kem_expanded_secret_key_wipe, 1);
    rb_define_module_function(mPQCrypto, "hybrid_kem_decapsulate", pqcrypto_hybrid_kem_decapsulate,
                              2);
    rb_define_module_function(mPQCrypto, "hybrid_kem_decapsulate_expanded",
                              pqcrypto_hybrid_kem_decapsulate_expanded, 2);
    rb_define_module_function(mPQCrypto, "hybrid_kem_decapsulate_expanded_object",
                              pqcrypto_hybrid_kem_decapsulate_expanded_object, 2);
    rb_define_module_function(mPQCrypto, "sign_keypair", pqcrypto_sign_keypair, 0);
    rb_define_module_function(mPQCrypto, "sign", pqcrypto_sign, -1);
    rb_define_module_function(mPQCrypto, "verify", pqcrypto_verify, -1);
    rb_define_module_function(mPQCrypto, "ml_dsa_44_keypair", pqcrypto_ml_dsa_44_keypair, 0);
    rb_define_module_function(mPQCrypto, "ml_dsa_44_keypair_from_seed",
                              pqcrypto_ml_dsa_44_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_keypair_from_seed",
                              pqcrypto_ml_dsa_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_44_sign", pqcrypto_ml_dsa_44_sign, -1);
    rb_define_module_function(mPQCrypto, "ml_dsa_44_verify", pqcrypto_ml_dsa_44_verify, -1);
    rb_define_module_function(mPQCrypto, "ml_dsa_87_keypair", pqcrypto_ml_dsa_87_keypair, 0);
    rb_define_module_function(mPQCrypto, "ml_dsa_87_keypair_from_seed",
                              pqcrypto_ml_dsa_87_keypair_from_seed, 1);
    rb_define_module_function(mPQCrypto, "ml_dsa_87_sign", pqcrypto_ml_dsa_87_sign, -1);
    rb_define_module_function(mPQCrypto, "ml_dsa_87_verify", pqcrypto_ml_dsa_87_verify, -1);
    rb_define_module_function(mPQCrypto, "ct_equals", pqcrypto_ct_equals, 2);
    rb_define_module_function(mPQCrypto, "secure_wipe", pqcrypto_secure_wipe, 1);
    rb_define_module_function(mPQCrypto, "version", pqcrypto_version, 0);
    rb_define_module_function(mPQCrypto, "public_key_to_pqc_container_der",
                              pqcrypto_public_key_to_pqc_container_der, 2);
    rb_define_module_function(mPQCrypto, "public_key_to_pqc_container_pem",
                              pqcrypto_public_key_to_pqc_container_pem, 2);
    rb_define_module_function(mPQCrypto, "secret_key_to_pqc_container_der",
                              pqcrypto_secret_key_to_pqc_container_der, 2);
    rb_define_module_function(mPQCrypto, "secret_key_to_pqc_container_pem",
                              pqcrypto_secret_key_to_pqc_container_pem, 2);
    rb_define_module_function(mPQCrypto, "public_key_from_pqc_container_der",
                              pqcrypto_public_key_from_pqc_container_der, 1);
    rb_define_module_function(mPQCrypto, "public_key_from_pqc_container_pem",
                              pqcrypto_public_key_from_pqc_container_pem, 1);
    rb_define_module_function(mPQCrypto, "secret_key_from_pqc_container_der",
                              pqcrypto_secret_key_from_pqc_container_der, 1);
    rb_define_module_function(mPQCrypto, "secret_key_from_pqc_container_pem",
                              pqcrypto_secret_key_from_pqc_container_pem, 1);
    rb_define_module_function(mPQCrypto, "pkcs8_private_key_info_to_der",
                              pqcrypto_pkcs8_private_key_info_to_der, 2);
    rb_define_module_function(mPQCrypto, "pkcs8_private_key_info_from_der",
                              pqcrypto_pkcs8_private_key_info_from_der, 1);
    rb_define_module_function(mPQCrypto, "pkcs8_encrypt_der", pqcrypto_pkcs8_encrypt_der, 3);
    rb_define_module_function(mPQCrypto, "pkcs8_decrypt_der", pqcrypto_pkcs8_decrypt_der, 2);
    rb_define_module_function(mPQCrypto, "pkcs8_encrypted_der?", pqcrypto_pkcs8_encrypted_der_p, 1);
    rb_define_module_function(mPQCrypto, "pkcs8_der_to_pem", pqcrypto_pkcs8_der_to_pem, 2);
    rb_define_module_function(mPQCrypto, "pkcs8_pem_to_der", pqcrypto_pkcs8_pem_to_der, 1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_extract_tr",
                              pqcrypto__native_mldsa_extract_tr, -1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_compute_tr",
                              pqcrypto__native_mldsa_compute_tr, -1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_mu_builder_new",
                              pqcrypto__native_mldsa_mu_builder_new, 2);
    rb_define_module_function(mPQCrypto, "_native_mldsa_mu_builder_update",
                              pqcrypto__native_mldsa_mu_builder_update, 2);
    rb_define_module_function(mPQCrypto, "_native_mldsa_mu_builder_finalize",
                              pqcrypto__native_mldsa_mu_builder_finalize, 1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_mu_builder_release",
                              pqcrypto__native_mldsa_mu_builder_release, 1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_sign_mu", pqcrypto__native_mldsa_sign_mu,
                              -1);
    rb_define_module_function(mPQCrypto, "_native_mldsa_verify_mu",
                              pqcrypto__native_mldsa_verify_mu, -1);

    define_constants();
}
