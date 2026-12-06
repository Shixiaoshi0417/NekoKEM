#include "nekokem.h"
#include "nekokem_internal.h"

#include "file.h"
#include "hybrid.h"
#include "identity.h"
#include "private_key.h"
#include "secure_mem.h"
#include "windows_io.h"

#include <limits.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static int valid_path(const char *path)
{
    return path != NULL && path[0] != '\0';
}

static int generate_keypair(const char *public_key_path,
                            const char *private_key_path,
                            const unsigned char *password,
                            size_t password_len,
                            int replace)
{
    const char *paths[2];
    size_t index;

    if (!valid_path(public_key_path) || !valid_path(private_key_path)) {
        fprintf(stderr, file_message("NekoKEM Core received an empty key path\n"));
        return 0;
    }
    if (password == NULL || password_len == 0U) {
        fprintf(stderr, file_message("A non-empty private-key password is required\n"));
        return 0;
    }
    paths[0] = public_key_path;
    paths[1] = private_key_path;
    for (index = 0U; replace == 0 && index < 2U; ++index) {
        int exists = 0;

        /* Checked before generating; the commit also refuses to replace. */
        if (!file_path_exists(paths[index], &exists)) {
            print_system_error("Cannot check the key file path");
            return 0;
        }
        if (exists != 0) {
            fprintf(stderr,
                    file_message("Key file %s already exists; key generation never replaces existing keys\n"),
                    file_display_safe_path(paths[index]));
            return 0;
        }
    }
    return hybrid_generate_keypair(public_key_path, private_key_path,
                                   password, password_len, replace);
}

int nekokem_generate_keypair(const char *public_key_path,
                             const char *private_key_path,
                             const unsigned char *password,
                             size_t password_len)
{
    return generate_keypair(public_key_path, private_key_path,
                            password, password_len, 0);
}

int nekokem_replace_keypair(const char *public_key_path,
                            const char *private_key_path,
                            const unsigned char *password,
                            size_t password_len)
{
    return generate_keypair(public_key_path, private_key_path,
                            password, password_len, 1);
}

static int digest_public_key_component(EVP_MD_CTX *context,
                                       EVP_PKEY *key)
{
    unsigned char length_prefix[4];
    unsigned char *der = NULL;
    unsigned char *cursor;
    int encoded_len;
    int result_len;
    int success = 0;

    encoded_len = i2d_PUBKEY(key, NULL);
    if (encoded_len <= 0 || (uint64_t)encoded_len > UINT32_MAX) {
        print_openssl_error("Cannot query public-key DER length");
        goto cleanup;
    }
    der = OPENSSL_malloc((size_t)encoded_len);
    if (der == NULL) {
        print_openssl_error("Cannot allocate public-key DER buffer");
        goto cleanup;
    }
    cursor = der;
    result_len = i2d_PUBKEY(key, &cursor);
    if (result_len != encoded_len ||
        cursor != der + (size_t)encoded_len) {
        print_openssl_error("Cannot encode public key as DER");
        goto cleanup;
    }

    length_prefix[0] = (unsigned char)((uint32_t)encoded_len >> 24);
    length_prefix[1] = (unsigned char)((uint32_t)encoded_len >> 16);
    length_prefix[2] = (unsigned char)((uint32_t)encoded_len >> 8);
    length_prefix[3] = (unsigned char)(uint32_t)encoded_len;
    if (EVP_DigestUpdate(context, length_prefix,
                         sizeof(length_prefix)) != 1 ||
        EVP_DigestUpdate(context, der, (size_t)encoded_len) != 1) {
        print_openssl_error("Cannot update public-key fingerprint");
        goto cleanup;
    }
    success = 1;

cleanup:
    OPENSSL_free(der);
    return success;
}

static int legacy_fingerprint(const HybridKeys *keys,
                                   char *output,
                                   size_t output_size)
{
    static const unsigned char domain[] =
        "NekoKEM v2 hybrid public-key fingerprint";
    static const char hex[] = "0123456789ABCDEF";
    EVP_MD_CTX *context = NULL;
    unsigned char fingerprint[EVP_MAX_MD_SIZE] = {0};
    unsigned int fingerprint_len = 0U;
    size_t input_index;
    size_t output_index = 0U;
    int success = 0;

    if (keys == NULL || keys->x448 == NULL || keys->mlkem == NULL ||
        output == NULL ||
        output_size < NEKOKEM_FINGERPRINT_STRING_SIZE) {
        fprintf(stderr, file_message("Invalid fingerprint input or output buffer\n"));
        goto cleanup;
    }
    output[0] = '\0';
    context = EVP_MD_CTX_new();
    if (context == NULL) {
        print_openssl_error("Cannot create fingerprint context");
        goto cleanup;
    }
    if (EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(context, domain, sizeof(domain) - 1U) != 1 ||
        !digest_public_key_component(context, keys->x448) ||
        !digest_public_key_component(context, keys->mlkem) ||
        EVP_DigestFinal_ex(context, fingerprint,
                           &fingerprint_len) != 1) {
        print_openssl_error("Cannot calculate public-key fingerprint");
        goto cleanup;
    }
    if (fingerprint_len != 32U) {
        fprintf(stderr, file_message("Unexpected SHA-256 fingerprint length\n"));
        goto cleanup;
    }

    for (input_index = 0U; input_index < fingerprint_len;
         ++input_index) {
        output[output_index++] =
            hex[(fingerprint[input_index] >> 4) & 0x0fU];
        output[output_index++] = hex[fingerprint[input_index] & 0x0fU];
        if (input_index + 1U < fingerprint_len) {
            output[output_index++] = ':';
        }
    }
    output[output_index] = '\0';
    success = 1;

cleanup:
    if (success == 0 && output != NULL && output_size > 0U) {
        output[0] = '\0';
    }
    secure_mem_clear(fingerprint, sizeof(fingerprint));
    EVP_MD_CTX_free(context);
    return success;
}

/* Identity fingerprint for a four-component key, legacy otherwise. */
static int fingerprint_hybrid_keys(const HybridKeys *keys,
                                   char *output,
                                   size_t output_size)
{
    unsigned char encoding[IDENTITY_ENCODING_SIZE];

    if (!hybrid_keys_have_identity(keys)) {
        return legacy_fingerprint(keys, output, output_size);
    }
    if (output == NULL || output_size < NEKOKEM_FINGERPRINT_STRING_SIZE) {
        fprintf(stderr, file_message("Invalid fingerprint input or output buffer\n"));
        return 0;
    }
    output[0] = '\0';
    return identity_encode(keys, encoding) &&
           identity_fingerprint(encoding, output, output_size);
}

int nekokem_public_key_legacy_fingerprint(const char *public_key_path,
                                          char *output,
                                          size_t output_size)
{
    HybridKeys keys = {0};
    int success = 0;

    if (!valid_path(public_key_path) || output == NULL ||
        output_size < NEKOKEM_FINGERPRINT_STRING_SIZE) {
        fprintf(stderr, file_message("Invalid fingerprint output buffer or key path\n"));
        goto cleanup;
    }
    output[0] = '\0';
    if (!hybrid_load_public_keys(public_key_path, &keys) ||
        !legacy_fingerprint(&keys, output, output_size)) {
        goto cleanup;
    }
    success = 1;

cleanup:
    if (success == 0 && output != NULL && output_size > 0U) {
        output[0] = '\0';
    }
    hybrid_keys_cleanup(&keys);
    return success;
}

int nekokem_public_key_can_verify(const char *public_key_path)
{
    HybridKeys keys = {0};
    int identity;

    if (!valid_path(public_key_path) ||
        !hybrid_load_public_keys(public_key_path, &keys)) {
        return 0;
    }
    identity = hybrid_keys_have_identity(&keys);
    hybrid_keys_cleanup(&keys);
    return identity;
}

int nekokem_upgrade_to_identity_keys(const char *public_key_path,
                                     const char *private_key_path,
                                     const unsigned char *password,
                                     size_t password_len)
{
    if (!valid_path(public_key_path) || !valid_path(private_key_path)) {
        fprintf(stderr, file_message("NekoKEM Core received an empty key path\n"));
        return 0;
    }
    if (password == NULL || password_len == 0U) {
        fprintf(stderr, file_message("A non-empty private-key password is required\n"));
        return 0;
    }
    if (!nekokem_private_key_exists(private_key_path)) {
        fprintf(stderr, file_message("Only a protected NKPR private key can be upgraded\n"));
        return 0;
    }
    /* The caller's own key, as documented: NKPR v1 is accepted. */
    return hybrid_upgrade_to_identity(public_key_path, private_key_path,
                                      password, password_len, 1) == 1;
}

int nekokem_public_key_fingerprint(const char *public_key_path,
                                   char *output,
                                   size_t output_size)
{
    HybridKeys keys = {0};
    int success = 0;

    if (!valid_path(public_key_path) || output == NULL ||
        output_size < NEKOKEM_FINGERPRINT_STRING_SIZE) {
        fprintf(stderr, file_message("Invalid fingerprint output buffer or key path\n"));
        goto cleanup;
    }
    output[0] = '\0';
    if (!hybrid_load_public_keys(public_key_path, &keys) ||
        !fingerprint_hybrid_keys(&keys, output, output_size)) {
        goto cleanup;
    }
    success = 1;

cleanup:
    if (success == 0 && output != NULL && output_size > 0U) {
        output[0] = '\0';
    }
    hybrid_keys_cleanup(&keys);
    return success;
}

int nekokem_internal_private_key_fingerprint(
    const char *private_key_path,
    const unsigned char *password,
    size_t password_len,
    uint32_t flags,
    char *output,
    size_t output_size)
{
    HybridKeys keys = {0};
    int loaded;
    int success = 0;

    if (!valid_path(private_key_path) || password == NULL ||
        password_len == 0U || output == NULL ||
        output_size < NEKOKEM_FINGERPRINT_STRING_SIZE ||
        (flags & ~(uint32_t)NEKOKEM_PRIVATE_KEY_LEGACY) != 0U) {
        fprintf(stderr, file_message("Invalid private-key fingerprint argument\n"));
        goto cleanup;
    }
    output[0] = '\0';
    if (!nekokem_private_key_exists(private_key_path)) {
        goto cleanup;
    }
    /* A temporary or imported key may come from someone else: the caller
     * decides whether this is the installation's own key. */
    loaded = hybrid_load_protected_private_keys(
        private_key_path, password, password_len,
        (flags & NEKOKEM_PRIVATE_KEY_LEGACY) != 0U, &keys);
    if (loaded == HYBRID_LEGACY_KEY_REFUSED) {
        success = NEKOKEM_ERROR_LEGACY_PRIVATE_KEY;
        goto cleanup;
    }
    if (loaded != 1 || !fingerprint_hybrid_keys(&keys, output, output_size)) {
        goto cleanup;
    }
    success = 1;

cleanup:
    if (success != 1 && output != NULL && output_size > 0U) {
        output[0] = '\0';
    }
    hybrid_keys_cleanup(&keys);
    return success;
}

int nekokem_private_key_is_legacy(const char *private_key_path)
{
    unsigned char header[sizeof(NKPR_MAGIC)];
    int legacy;

    if (!valid_path(private_key_path) ||
        !file_peek_regular(private_key_path, header, sizeof(header))) {
        return 0;
    }
    legacy = private_key_data_is_protected(header, sizeof(header)) &&
             (header[4] == NKPR_VERSION || header[4] == NKPR_VERSION_IDENTITY);
    secure_mem_clear(header, sizeof(header));
    return legacy;
}

int nekokem_update_private_key_format(const char *public_key_path,
                                      const char *private_key_path,
                                      const unsigned char *password,
                                      size_t password_len,
                                      uint32_t flags)
{
    unsigned char header[sizeof(NKPR_MAGIC)];
    unsigned int version;
    int accept_legacy = (flags & NEKOKEM_PRIVATE_KEY_LEGACY) != 0U;
    int result;

    if ((flags & ~(uint32_t)NEKOKEM_PRIVATE_KEY_LEGACY) != 0U) {
        fprintf(stderr, file_message("Invalid private-key decryption request\n"));
        return 0;
    }
    if (!valid_path(public_key_path) || !valid_path(private_key_path)) {
        fprintf(stderr, file_message("NekoKEM Core received an empty key path\n"));
        return 0;
    }
    if (password == NULL || password_len == 0U) {
        fprintf(stderr, file_message("A non-empty private-key password is required\n"));
        return 0;
    }
    if (!nekokem_private_key_exists(private_key_path) ||
        !file_peek_regular(private_key_path, header, sizeof(header))) {
        fprintf(stderr, file_message("Only a protected NKPR private key can be upgraded\n"));
        return 0;
    }
    version = header[4];
    secure_mem_clear(header, sizeof(header));
    /* The header only picks the operation. Whether an older format may be
     * opened is decided again on the bytes that are decrypted, so a file
     * replaced after this read cannot slip past the legacy rule. An NKPR v3
     * key is not written again, but the password and the pair are still
     * checked, so success always means both are right. */
    result = version == NKPR_VERSION
                 ? hybrid_upgrade_to_identity(public_key_path,
                                              private_key_path, password,
                                              password_len, accept_legacy)
                 : hybrid_rewrite_identity_keys(
                       public_key_path, private_key_path, password,
                       password_len, version != NKPR_VERSION_COMMITTED,
                       accept_legacy);
    if (result == HYBRID_LEGACY_KEY_REFUSED) {
        return NEKOKEM_ERROR_LEGACY_PRIVATE_KEY;
    }
    return result == 1;
}

int nekokem_change_private_key_password(const char *public_key_path,
                                        const char *private_key_path,
                                        const unsigned char *old_password,
                                        size_t old_password_len,
                                        const unsigned char *new_password,
                                        size_t new_password_len,
                                        uint32_t flags)
{
    int result;

    if ((flags & ~(uint32_t)NEKOKEM_PRIVATE_KEY_LEGACY) != 0U) {
        fprintf(stderr, file_message("Invalid private-key decryption request\n"));
        return 0;
    }
    if (!valid_path(public_key_path) || !valid_path(private_key_path)) {
        fprintf(stderr, file_message("NekoKEM Core received an empty key path\n"));
        return 0;
    }
    if (old_password == NULL || old_password_len == 0U ||
        new_password == NULL || new_password_len == 0U) {
        fprintf(stderr, file_message("A non-empty private-key password is required\n"));
        return 0;
    }
    if (!nekokem_private_key_exists(private_key_path)) {
        fprintf(stderr, file_message("Only a protected NKPR private key can change its password\n"));
        return 0;
    }
    /* The legacy rule is decided on the bytes that are decrypted. */
    result = hybrid_change_identity_password(
        public_key_path, private_key_path, old_password, old_password_len,
        new_password, new_password_len,
        (flags & NEKOKEM_PRIVATE_KEY_LEGACY) != 0U);
    if (result == HYBRID_LEGACY_KEY_REFUSED) {
        return NEKOKEM_ERROR_LEGACY_PRIVATE_KEY;
    }
    return result == 1;
}

int nekokem_export_private_key_legacy(const char *private_key_path,
                                      const unsigned char *password,
                                      size_t password_len,
                                      const char *output_path,
                                      uint32_t flags)
{
    int result;

    if ((flags & ~(uint32_t)NEKOKEM_PRIVATE_KEY_LEGACY) != 0U) {
        fprintf(stderr, file_message("Invalid private-key decryption request\n"));
        return 0;
    }
    if (!valid_path(private_key_path) || !valid_path(output_path)) {
        fprintf(stderr, file_message("NekoKEM Core received an empty key path\n"));
        return 0;
    }
    if (password == NULL || password_len == 0U) {
        fprintf(stderr, file_message("A non-empty private-key password is required\n"));
        return 0;
    }
    if (!nekokem_private_key_exists(private_key_path)) {
        fprintf(stderr, file_message("Only a protected NKPR private key can be exported\n"));
        return 0;
    }
    result = hybrid_export_private_key_legacy(
        private_key_path, password, password_len, output_path,
        (flags & NEKOKEM_PRIVATE_KEY_LEGACY) != 0U);
    if (result == HYBRID_LEGACY_KEY_REFUSED) {
        return NEKOKEM_ERROR_LEGACY_PRIVATE_KEY;
    }
    return result == 1;
}

int nekokem_private_key_requires_password(const char *private_key_path)
{
    unsigned char magic[sizeof(NKPR_MAGIC) - 1U];
    int encrypted;

    if (!valid_path(private_key_path) ||
        !file_peek_regular(private_key_path, magic, sizeof(magic))) {
        return 0;
    }
    encrypted = private_key_data_is_protected(magic, sizeof(magic));
    secure_mem_clear(magic, sizeof(magic));
    return encrypted;
}

typedef struct {
    NekoKEMProgressCallback callback;
    void *user_data;
    uint64_t offset;
    uint64_t total;
} ReencryptProgress;

/* Both passes report into one range: decryption first, then encryption. */
static int reencrypt_progress(uint64_t processed, uint64_t total, void *user_data)
{
    ReencryptProgress *progress = user_data;

    if (progress->callback == NULL) {
        return 1;
    }
    if (progress->total == 0U) {
        progress->total = total > UINT64_MAX / 2U ? UINT64_MAX : total * 2U;
    }
    if (processed > total) {
        processed = total;
    }
    return progress->callback(progress->offset + processed > progress->total
                                  ? progress->total
                                  : progress->offset + processed,
                              progress->total, progress->user_data);
}

/* "<directory>/.nekokem-reencrypt-<32 hex digits>", or NULL. */
static char *reencrypt_work_path(const char *work_directory,
                                 const char *output_path)
{
    static const char prefix[] = ".nekokem-reencrypt-";
    static const char hex[] = "0123456789abcdef";
    unsigned char random[16];
    size_t directory_len;
    size_t index;
    char *path;
    char *cursor;

    if (work_directory != NULL) {
        directory_len = strlen(work_directory);
    } else {
        const char *slash = strrchr(output_path, '/');
#ifdef _WIN32
        const char *backslash = strrchr(output_path, '\\');

        if (backslash != NULL && (slash == NULL || backslash > slash)) {
            slash = backslash;
        }
#endif
        work_directory = slash != NULL ? output_path : ".";
        directory_len = slash != NULL ? (size_t)(slash - output_path) : 1U;
        if (slash == output_path) {
            directory_len = 1U; /* the root directory "/" */
        }
    }
    if (directory_len == 0U ||
        RAND_bytes(random, (int)sizeof(random)) != 1) {
        fprintf(stderr, file_message("Cannot prepare a private work file\n"));
        return NULL;
    }
    path = malloc(directory_len + 1U + sizeof(prefix) - 1U +
                  2U * sizeof(random) + 1U);
    if (path == NULL) {
        fprintf(stderr, file_message("Cannot prepare a private work file\n"));
        return NULL;
    }
    memcpy(path, work_directory, directory_len);
    cursor = path + directory_len;
    if (cursor[-1] != '/' && cursor[-1] != '\\') {
        *cursor++ = '/';
    }
    memcpy(cursor, prefix, sizeof(prefix) - 1U);
    cursor += sizeof(prefix) - 1U;
    for (index = 0U; index < sizeof(random); ++index) {
        *cursor++ = hex[random[index] >> 4];
        *cursor++ = hex[random[index] & 0x0FU];
    }
    *cursor = '\0';
    return path;
}

static void reencrypt_remove_work_file(const char *path)
{
#ifdef _WIN32
    (void)windows_delete_regular(path);
#else
    (void)unlink(path);
#endif
}

int nekokem_reencrypt_file_with_progress(
    const char *input_path,
    const char *output_path,
    const char *const *public_key_paths,
    size_t public_key_count,
    const NekoKEMReencryptOptions *options,
    NekoKEMVerifyResult *verify_result,
    NekoKEMEncryptResult *encrypt_result,
    NekoKEMProgressCallback progress_callback,
    void *progress_user_data)
{
    NekoKEMVerifyPolicy policy = {sizeof(policy), 0U, NULL, 0U, NULL};
    NekoKEMVerifyResult verified;
    NekoKEMEncryptOptions encrypt_options;
    ReencryptProgress progress = {progress_callback, progress_user_data, 0U, 0U};
    char *work_path = NULL;
    int previous_no_replace;
    int result;

    memset(&verified, 0, sizeof(verified));
    verified.struct_size = sizeof(verified);
    if (encrypt_result != NULL &&
        encrypt_result->struct_size >= sizeof(*encrypt_result)) {
        encrypt_result->format_version = 0;
        encrypt_result->signed_by_sender = 0;
    }
    if (options == NULL || options->struct_size < sizeof(*options) ||
        (options->flags & ~(uint32_t)(NEKOKEM_REENCRYPT_UNSIGNED |
                                      NEKOKEM_REENCRYPT_LEGACY_PRIVATE_KEY |
                                      NEKOKEM_REENCRYPT_DROP_NAME)) != 0U ||
        (verify_result != NULL &&
         verify_result->struct_size < sizeof(*verify_result)) ||
        (encrypt_result != NULL &&
         encrypt_result->struct_size < sizeof(*encrypt_result))) {
        fprintf(stderr, file_message("Invalid NekoKEM re-encryption options\n"));
        return NEKOKEM_OPERATION_ERROR;
    }
    if (!valid_path(input_path) || !valid_path(output_path) ||
        !valid_path(options->private_key_path) ||
        (options->work_directory != NULL && options->work_directory[0] == '\0')) {
        fprintf(stderr, file_message("NekoKEM Core received an empty file path\n"));
        return NEKOKEM_OPERATION_ERROR;
    }
    if (public_key_paths == NULL || public_key_count == 0U ||
        public_key_count > NEKOKEM_MAX_RECIPIENTS) {
        fprintf(stderr, file_message("Invalid recipient public-key list\n"));
        return NEKOKEM_OPERATION_ERROR;
    }
    /* The output must never replace the private key or a trusted signer's
     * key, whichever kind of file the second pass writes. */
    if (!file_output_spares_keys(output_path, &options->private_key_path, 1U) ||
        (options->policy != NULL &&
         options->policy->trusted_signer_count > 0U &&
         options->policy->trusted_signer_paths != NULL &&
         !file_output_spares_keys(output_path,
                                  options->policy->trusted_signer_paths,
                                  options->policy->trusted_signer_count))) {
        return NEKOKEM_OPERATION_ERROR;
    }
    if (options->policy != NULL) {
        policy = *options->policy;
    }
    if ((options->flags & NEKOKEM_REENCRYPT_LEGACY_PRIVATE_KEY) != 0U) {
        policy.flags |= NEKOKEM_VERIFY_LEGACY_PRIVATE_KEY;
    }
    work_path = reencrypt_work_path(options->work_directory, output_path);
    if (work_path == NULL) {
        return NEKOKEM_OPERATION_ERROR;
    }

    /* A name collision fails instead of replacing someone else's file. */
    previous_no_replace = file_set_output_no_replace(1);
    result = nekokem_decrypt_file_verified_with_progress(
        input_path, work_path, options->private_key_path, options->password,
        options->password_len, &policy, &verified, reencrypt_progress,
        &progress);
    (void)file_set_output_no_replace(previous_no_replace);
    if (verify_result != NULL) {
        size_t size = verify_result->struct_size;

        memcpy(verify_result, &verified, sizeof(verified));
        verify_result->struct_size = size;
    }
    if (result != NEKOKEM_OPERATION_SUCCESS) {
        goto cleanup;
    }

    memset(&encrypt_options, 0, sizeof(encrypt_options));
    encrypt_options.struct_size = sizeof(encrypt_options);
    encrypt_options.sender_private_key_path = options->private_key_path;
    encrypt_options.password = options->password;
    encrypt_options.password_len = options->password_len;
    if ((options->flags & NEKOKEM_REENCRYPT_UNSIGNED) != 0U) {
        encrypt_options.flags |= NEKOKEM_ENCRYPT_UNSIGNED;
    }
    if ((options->flags & NEKOKEM_REENCRYPT_LEGACY_PRIVATE_KEY) != 0U) {
        encrypt_options.flags |= NEKOKEM_ENCRYPT_LEGACY_SENDER_KEY;
    }
    if ((options->flags & NEKOKEM_REENCRYPT_DROP_NAME) == 0U &&
        verified.original_name[0] != '\0') {
        encrypt_options.original_name = verified.original_name;
    }
    progress.offset = progress.total / 2U;
    result = nekokem_encrypt_file_v5_with_progress(
        work_path, output_path, public_key_paths, public_key_count,
        &encrypt_options, encrypt_result, reencrypt_progress, &progress);

cleanup:
    reencrypt_remove_work_file(work_path);
    free(work_path);
    secure_mem_clear(&verified, sizeof(verified));
    return result;
}
