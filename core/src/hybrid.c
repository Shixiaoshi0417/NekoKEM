#include "hybrid.h"
#include "identity.h"
#include "private_key.h"
#include "secure_mem.h"
#include "x448_encoding.h"

#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define X448_MAX_SHARED_SECRET_SIZE 1024U
#define MAX_PUBLIC_KEY_FILE_SIZE (1024U * 1024U)
#define MAX_PRIVATE_KEY_FILE_SIZE (1024U * 1024U)

static int x448_private_key_is_usable(EVP_PKEY *key);
static int load_protected_contents(const unsigned char *contents,
                                   size_t contents_len,
                                   const unsigned char *password,
                                   size_t password_len,
                                   int accept_legacy,
                                   HybridKeys *keys);

static int bio_remaining_is_whitespace(BIO *input)
{
    unsigned char buffer[256];

    while (BIO_ctrl_pending(input) > 0U) {
        int count = BIO_read(input, buffer, (int)sizeof(buffer));
        int index;

        if (count <= 0) {
            print_openssl_error("Cannot finish parsing hybrid key file");
            return 0;
        }
        for (index = 0; index < count; ++index) {
            if (isspace(buffer[index]) == 0) {
                fprintf(stderr, file_message("Hybrid key file has trailing data\n"));
                return 0;
            }
        }
    }
    return 1;
}

static int validate_key(EVP_PKEY *key,
                        const char *algorithm,
                        const char *description)
{
    if (key == NULL || EVP_PKEY_is_a(key, algorithm) != 1) {
        fprintf(stderr, file_message("%s is not an %s key\n"), file_message(description), algorithm);
        return 0;
    }
    return 1;
}

static int validate_x448_public_encoding(EVP_PKEY *key)
{
    unsigned char encoded[X448_PUBLIC_KEY_SIZE];
    size_t length = sizeof(encoded);

    if (EVP_PKEY_get_raw_public_key(key, encoded, &length) != 1 ||
        length != sizeof(encoded)) {
        print_openssl_error("Cannot read the recipient X448 public key");
        return 0;
    }
    if (!x448_public_is_canonical(encoded)) {
        fprintf(stderr, file_message("Non-canonical X448 public key\n"));
        return 0;
    }
    /* Encryption would fail on it later; refuse it where it is read. */
    if (x448_public_has_small_order(encoded)) {
        fprintf(stderr, file_message("Small-order X448 public key\n"));
        return 0;
    }
    return 1;
}

static EVP_PKEY *generate_key(const char *algorithm)
{
    EVP_PKEY_CTX *context = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY *result = NULL;

    context = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    if (context == NULL) {
        print_openssl_error("Cannot create hybrid key generation context");
        goto cleanup;
    }
    if (EVP_PKEY_keygen_init(context) <= 0) {
        print_openssl_error("Cannot initialize hybrid key generation");
        goto cleanup;
    }
    if (EVP_PKEY_keygen(context, &key) <= 0) {
        print_openssl_error("Cannot generate hybrid key component");
        goto cleanup;
    }
    result = key;
    key = NULL;

cleanup:
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(context);
    return result;
}

void hybrid_keys_cleanup(HybridKeys *keys)
{
    if (keys == NULL) {
        return;
    }
    EVP_PKEY_free(keys->x448);
    EVP_PKEY_free(keys->mlkem);
    EVP_PKEY_free(keys->ed448);
    EVP_PKEY_free(keys->mldsa);
    keys->x448 = NULL;
    keys->mlkem = NULL;
    keys->ed448 = NULL;
    keys->mldsa = NULL;
}

int hybrid_keys_have_identity(const HybridKeys *keys)
{
    return keys != NULL && keys->ed448 != NULL && keys->mldsa != NULL;
}

static void hybrid_keys_reset(HybridKeys *keys)
{
    keys->x448 = NULL;
    keys->mlkem = NULL;
    keys->ed448 = NULL;
    keys->mldsa = NULL;
}

/* Whether a memory BIO holds anything but whitespace; never consumes. */
static int bio_has_more_content(BIO *input)
{
    char *data = NULL;
    long length = BIO_get_mem_data(input, &data);
    long index;

    for (index = 0; data != NULL && index < length; ++index) {
        if (isspace((unsigned char)data[index]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int write_private_pem(BIO *output, const HybridKeys *keys)
{
    if (PEM_write_bio_PrivateKey(output, keys->x448,
                                 NULL, NULL, 0, NULL, NULL) != 1 ||
        PEM_write_bio_PrivateKey(output, keys->mlkem,
                                 NULL, NULL, 0, NULL, NULL) != 1 ||
        (hybrid_keys_have_identity(keys) &&
         (PEM_write_bio_PrivateKey(output, keys->ed448,
                                   NULL, NULL, 0, NULL, NULL) != 1 ||
          PEM_write_bio_PrivateKey(output, keys->mldsa,
                                   NULL, NULL, 0, NULL, NULL) != 1))) {
        print_openssl_error("Cannot serialize hybrid private keys");
        return 0;
    }
    return 1;
}

int hybrid_write_public_keys(FILE *output, const HybridKeys *keys,
                             int include_identity)
{
    if (PEM_write_PUBKEY(output, keys->x448) != 1 ||
        PEM_write_PUBKEY(output, keys->mlkem) != 1 ||
        (include_identity != 0 &&
         (PEM_write_PUBKEY(output, keys->ed448) != 1 ||
          PEM_write_PUBKEY(output, keys->mldsa) != 1))) {
        print_openssl_error("Cannot write hybrid public keys");
        return 0;
    }
    return 1;
}

/*
 * The bytes of a key pair as one read-modify-write read them. The rewrite is
 * published only if both files still hold these bytes once the pair locks
 * are held, so a pair another process replaced meanwhile is never
 * overwritten with the keys read before.
 */
typedef struct {
    const char *public_path;
    const char *private_path;
    unsigned char *public_bytes;
    size_t public_len;
    unsigned char *private_bytes;
    size_t private_len;
} PairSnapshot;

static void pair_snapshot_cleanup(PairSnapshot *snapshot)
{
    OPENSSL_free(snapshot->public_bytes);
    secure_free(snapshot->private_bytes, snapshot->private_len);
    memset(snapshot, 0, sizeof(*snapshot));
}

/* The private file first: an older-format key is refused before the public
 * file is read, as when the files are loaded one by one. */
static int pair_snapshot_read_private(PairSnapshot *snapshot,
                                      const char *public_path,
                                      const char *private_path)
{
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->public_path = public_path;
    snapshot->private_path = private_path;
    return file_read_sensitive(private_path, NKPR_MAX_CONTAINER_SIZE,
                               &snapshot->private_bytes,
                               &snapshot->private_len);
}

static int pair_snapshot_read_public(PairSnapshot *snapshot)
{
    return file_read_regular(snapshot->public_path, MAX_PUBLIC_KEY_FILE_SIZE,
                             &snapshot->public_bytes, &snapshot->public_len);
}

static int pair_snapshot_read(PairSnapshot *snapshot,
                              const char *public_path,
                              const char *private_path)
{
    if (!pair_snapshot_read_private(snapshot, public_path, private_path) ||
        !pair_snapshot_read_public(snapshot)) {
        pair_snapshot_cleanup(snapshot);
        return 0;
    }
    return 1;
}

static int same_bytes(const unsigned char *bytes, size_t length,
                      const unsigned char *expected, size_t expected_len)
{
    return length == expected_len &&
           (length == 0U || CRYPTO_memcmp(bytes, expected, length) == 0);
}

/* AtomicPairCheck: runs with both pair locks held. */
static int pair_snapshot_unchanged(void *context)
{
    const PairSnapshot *snapshot = context;
    PairSnapshot current;
    int unchanged;

    if (!pair_snapshot_read(&current, snapshot->public_path,
                            snapshot->private_path)) {
        return 0;
    }
    unchanged = same_bytes(current.public_bytes, current.public_len,
                           snapshot->public_bytes, snapshot->public_len) &&
                same_bytes(current.private_bytes, current.private_len,
                           snapshot->private_bytes, snapshot->private_len);
    pair_snapshot_cleanup(&current);
    if (!unchanged) {
        fprintf(stderr, file_message("The key files changed during this operation; nothing was written\n"));
    }
    return unchanged;
}

/*
 * Writes an identity key pair as public PEM and NKPR v3, committed together.
 * With expected, the existing pair is replaced only if it still matches it.
 */
static int write_identity_key_files(const HybridKeys *keys,
                                    const char *public_path,
                                    const char *private_path,
                                    const unsigned char *password,
                                    size_t password_len,
                                    int replace,
                                    PairSnapshot *expected)
{
    AtomicFile public_file = {0};
    AtomicFile private_file = {0};
    BIO *private_bio = NULL;
    BUF_MEM *private_buffer = NULL;
    int success = 0;

    private_bio = BIO_new(BIO_s_mem());
    if (private_bio == NULL) {
        print_openssl_error("Cannot create hybrid private-key memory BIO");
        goto cleanup;
    }
    if (!write_private_pem(private_bio, keys)) {
        goto cleanup;
    }
    if (BIO_get_mem_ptr(private_bio, &private_buffer) <= 0 ||
        private_buffer == NULL || private_buffer->data == NULL ||
        private_buffer->length == 0U ||
        private_buffer->length > NKPR_MAX_PEM_SIZE ||
        private_buffer->length > (size_t)INT_MAX) {
        fprintf(stderr, file_message("Invalid serialized hybrid private-key length\n"));
        goto cleanup;
    }
    if (!atomic_file_open(&public_file, public_path, 0644) ||
        !hybrid_write_public_keys(public_file.stream, keys, 1)) {
        goto cleanup;
    }
    if (!protected_private_key_stage_version(
            &private_file, private_path,
            (const unsigned char *)private_buffer->data,
            private_buffer->length, password, password_len,
            NKPR_VERSION_COMMITTED) ||
        !(expected != NULL
              ? atomic_file_commit_pair_checked(&public_file, &private_file,
                                                pair_snapshot_unchanged,
                                                expected)
          : replace != 0
              ? atomic_file_commit_pair(&public_file, &private_file)
              : atomic_file_commit_pair_new(&public_file, &private_file))) {
        goto cleanup;
    }
    success = 1;

cleanup:
    atomic_file_abort(&public_file);
    atomic_file_abort(&private_file);
    if (private_buffer != NULL && private_buffer->data != NULL) {
        secure_mem_clear(private_buffer->data, private_buffer->max);
    }
    BIO_free(private_bio);
    return success;
}

int hybrid_generate_keypair(const char *public_path,
                            const char *private_path,
                            const unsigned char *password,
                            size_t password_len,
                            int replace)
{
    HybridKeys keys = {0};
    int success = 0;

    keys.x448 = generate_key(X448_ALGORITHM_NAME);
    keys.mlkem = generate_key(KEM_ALGORITHM_NAME);
    keys.ed448 = generate_key(ED448_ALGORITHM_NAME);
    keys.mldsa = generate_key(MLDSA_ALGORITHM_NAME);
    if (keys.x448 == NULL || keys.mlkem == NULL ||
        keys.ed448 == NULL || keys.mldsa == NULL) {
        goto cleanup;
    }
    success = write_identity_key_files(&keys, public_path, private_path,
                                       password, password_len, replace, NULL);

cleanup:
    hybrid_keys_cleanup(&keys);
    return success;
}

int hybrid_upgrade_to_identity(const char *public_path,
                               const char *private_path,
                               const unsigned char *password,
                               size_t password_len,
                               int accept_legacy)
{
    HybridKeys keys = {0};
    HybridKeys public_keys = {0};
    PairSnapshot snapshot;
    int success = 0;
    int loaded;

    /* Parsed from one read of each file, which the write then expects. */
    if (!pair_snapshot_read_private(&snapshot, public_path, private_path)) {
        pair_snapshot_cleanup(&snapshot);
        return 0;
    }
    loaded = load_protected_contents(snapshot.private_bytes,
                                     snapshot.private_len, password,
                                     password_len, accept_legacy, &keys);
    if (loaded != 1) {
        success = loaded == HYBRID_LEGACY_KEY_REFUSED ? loaded : 0;
        goto cleanup;
    }
    if (hybrid_keys_have_identity(&keys)) {
        fprintf(stderr, file_message("This key is already a signing identity key\n"));
        goto cleanup;
    }
    /* The public file must belong to this private key: never pair a
     * private key with someone else's public key. */
    if (!pair_snapshot_read_public(&snapshot) ||
        !hybrid_parse_public_keys(snapshot.public_bytes, snapshot.public_len,
                                  &public_keys) ||
        hybrid_keys_have_identity(&public_keys) ||
        EVP_PKEY_eq(public_keys.x448, keys.x448) != 1 ||
        EVP_PKEY_eq(public_keys.mlkem, keys.mlkem) != 1) {
        fprintf(stderr, file_message("The public key does not belong to this private key\n"));
        goto cleanup;
    }
    keys.ed448 = generate_key(ED448_ALGORITHM_NAME);
    keys.mldsa = generate_key(MLDSA_ALGORITHM_NAME);
    if (keys.ed448 == NULL || keys.mldsa == NULL) {
        goto cleanup;
    }
    success = write_identity_key_files(&keys, public_path, private_path,
                                       password, password_len, 1, &snapshot);

cleanup:
    hybrid_keys_cleanup(&public_keys);
    hybrid_keys_cleanup(&keys);
    pair_snapshot_cleanup(&snapshot);
    return success;
}

int hybrid_rewrite_identity_keys(const char *public_path,
                                 const char *private_path,
                                 const unsigned char *password,
                                 size_t password_len,
                                 int rewrite,
                                 int accept_legacy)
{
    return hybrid_change_identity_password(
        public_path, private_path, password, password_len,
        rewrite != 0 ? password : NULL, rewrite != 0 ? password_len : 0U,
        accept_legacy);
}

int hybrid_change_identity_password(const char *public_path,
                                    const char *private_path,
                                    const unsigned char *password,
                                    size_t password_len,
                                    const unsigned char *new_password,
                                    size_t new_password_len,
                                    int accept_legacy)
{
    HybridKeys keys = {0};
    HybridKeys public_keys = {0};
    PairSnapshot snapshot;
    int success = 0;
    int loaded;

    /* Parsed from one read of each file, which the write then expects. */
    if (!pair_snapshot_read_private(&snapshot, public_path, private_path)) {
        pair_snapshot_cleanup(&snapshot);
        return 0;
    }
    loaded = load_protected_contents(snapshot.private_bytes,
                                     snapshot.private_len, password,
                                     password_len, accept_legacy, &keys);
    if (loaded != 1) {
        success = loaded == HYBRID_LEGACY_KEY_REFUSED ? loaded : 0;
        goto cleanup;
    }
    if (!hybrid_keys_have_identity(&keys)) {
        fprintf(stderr, file_message("Upgrade this key to an identity key first\n"));
        goto cleanup;
    }
    /* The rewritten pair must be this key's own pair, as for an upgrade. */
    if (!pair_snapshot_read_public(&snapshot) ||
        !hybrid_parse_public_keys(snapshot.public_bytes, snapshot.public_len,
                                  &public_keys) ||
        !hybrid_keys_have_identity(&public_keys) ||
        EVP_PKEY_eq(public_keys.x448, keys.x448) != 1 ||
        EVP_PKEY_eq(public_keys.mlkem, keys.mlkem) != 1 ||
        EVP_PKEY_eq(public_keys.ed448, keys.ed448) != 1 ||
        EVP_PKEY_eq(public_keys.mldsa, keys.mldsa) != 1) {
        fprintf(stderr, file_message("The public key does not belong to this private key\n"));
        goto cleanup;
    }
    success = new_password == NULL ||
              write_identity_key_files(&keys, public_path, private_path,
                                       new_password, new_password_len, 1,
                                       &snapshot);

cleanup:
    hybrid_keys_cleanup(&public_keys);
    hybrid_keys_cleanup(&keys);
    pair_snapshot_cleanup(&snapshot);
    return success;
}

int hybrid_export_private_key_legacy(const char *private_path,
                                     const unsigned char *password,
                                     size_t password_len,
                                     const char *output_path,
                                     int accept_legacy)
{
    HybridKeys keys = {0};
    BIO *private_bio = NULL;
    BUF_MEM *private_buffer = NULL;
    const char *key_paths[1];
    int success = 0;
    int loaded;

    key_paths[0] = private_path;
    if (!file_output_spares_keys(output_path, key_paths, 1U)) {
        goto cleanup;
    }
    loaded = hybrid_load_protected_private_keys(private_path, password,
                                                password_len, accept_legacy,
                                                &keys);
    if (loaded != 1) {
        success = loaded == HYBRID_LEGACY_KEY_REFUSED ? loaded : 0;
        goto cleanup;
    }
    private_bio = BIO_new(BIO_s_mem());
    if (private_bio == NULL) {
        print_openssl_error("Cannot create hybrid private-key memory BIO");
        goto cleanup;
    }
    if (!write_private_pem(private_bio, &keys) ||
        BIO_get_mem_ptr(private_bio, &private_buffer) <= 0 ||
        private_buffer == NULL || private_buffer->data == NULL ||
        private_buffer->length == 0U ||
        private_buffer->length > NKPR_MAX_PEM_SIZE) {
        fprintf(stderr, file_message("Invalid serialized hybrid private-key length\n"));
        goto cleanup;
    }
    /* NekoKEM 5.2 and earlier read NKPR v2 identity keys and v1 legacy keys. */
    success = protected_private_key_write_version(
        output_path, (const unsigned char *)private_buffer->data,
        private_buffer->length, password, password_len,
        hybrid_keys_have_identity(&keys) ? NKPR_VERSION_IDENTITY
                                         : NKPR_VERSION);

cleanup:
    if (private_buffer != NULL && private_buffer->data != NULL) {
        secure_mem_clear(private_buffer->data, private_buffer->max);
    }
    BIO_free(private_bio);
    hybrid_keys_cleanup(&keys);
    return success;
}

static int reject_pem_password(char *buffer, int size,
                                int writing, void *user_data)
{
    (void)buffer;
    (void)size;
    (void)writing;
    (void)user_data;
    /* Core accepts plaintext PEM or NKPR; never invoke OpenSSL's terminal UI.
     * A result of 0 would be an empty password, so fail the callback. */
    return -1;
}

static int validate_components(const HybridKeys *keys)
{
    if (!validate_key(keys->x448, X448_ALGORITHM_NAME,
                      "First hybrid key component") ||
        !validate_x448_public_encoding(keys->x448) ||
        !validate_key(keys->mlkem, KEM_ALGORITHM_NAME,
                      "Second hybrid key component")) {
        return 0;
    }
    if (keys->ed448 == NULL && keys->mldsa == NULL) {
        return 1;
    }
    if (!validate_key(keys->ed448, ED448_ALGORITHM_NAME,
                      "Third identity key component") ||
        !validate_key(keys->mldsa, MLDSA_ALGORITHM_NAME,
                      "Fourth identity key component")) {
        return 0;
    }
    if (!identity_ed448_key_is_valid(keys->ed448)) {
        fprintf(stderr, file_message("Invalid Ed448 identity public key\n"));
        return 0;
    }
    return 1;
}

/*
 * expected_components: 2 or 4 for an NKPR container of known version, 0 for
 * plaintext PEM, which may hold either a two- or a four-component key.
 */
static int parse_hybrid_private_keys(const unsigned char *pem,
                                     size_t pem_len,
                                     int decrypted,
                                     unsigned int expected_components,
                                     HybridKeys *keys)
{
    BIO *input = NULL;
    HybridKeys loaded = {0};
    int four;
    int success = 0;

    hybrid_keys_reset(keys);
    if (pem == NULL || pem_len == 0U || pem_len > (size_t)INT_MAX) {
        fprintf(stderr, file_message("Invalid hybrid private-key PEM length\n"));
        goto cleanup;
    }
    input = BIO_new_mem_buf(pem, (int)pem_len);
    if (input == NULL) {
        print_openssl_error(
            "Cannot create hybrid private-key memory BIO");
        goto cleanup;
    }
    loaded.x448 = PEM_read_bio_PrivateKey(
        input, NULL, reject_pem_password, NULL);
    loaded.mlkem = PEM_read_bio_PrivateKey(
        input, NULL, reject_pem_password, NULL);
    four = loaded.x448 != NULL && loaded.mlkem != NULL &&
           (expected_components == 4U ||
            (expected_components == 0U && bio_has_more_content(input)));
    if (four) {
        loaded.ed448 = PEM_read_bio_PrivateKey(
            input, NULL, reject_pem_password, NULL);
        loaded.mldsa = PEM_read_bio_PrivateKey(
            input, NULL, reject_pem_password, NULL);
    }
    if (loaded.x448 == NULL || loaded.mlkem == NULL ||
        (four && (loaded.ed448 == NULL || loaded.mldsa == NULL))) {
        ERR_clear_error();
        /* Only decrypted NKPR contents point at the password; a plaintext
         * file that fails (a public key, any other file, damaged NKPR magic)
         * was never decrypted with one. */
        fputs(file_message(decrypted != 0
                               ? "Private-key password is incorrect or NKPR data is corrupted"
                               : "Cannot parse both hybrid key components"), stderr);
        fputc('\n', stderr);
        goto cleanup;
    }
    if (!validate_components(&loaded) ||
        !bio_remaining_is_whitespace(input)) {
        goto cleanup;
    }

    *keys = loaded;
    hybrid_keys_reset(&loaded);
    success = 1;

cleanup:
    BIO_free(input);
    hybrid_keys_cleanup(&loaded);
    return success;
}

int hybrid_parse_public_keys(const unsigned char *pem,
                             size_t pem_len,
                             HybridKeys *keys)
{
    BIO *input = NULL;
    HybridKeys loaded = {0};
    int success = 0;

    hybrid_keys_reset(keys);
    if (pem == NULL || pem_len > (size_t)INT_MAX) {
        fprintf(stderr, file_message("Invalid hybrid public-key PEM length\n"));
        goto cleanup;
    }
    input = BIO_new_mem_buf(pem, (int)pem_len);
    if (input == NULL) {
        print_openssl_error("Cannot create hybrid public-key memory BIO");
        goto cleanup;
    }
    /* A legacy encryption header would otherwise prompt on the terminal. */
    loaded.x448 = PEM_read_bio_PUBKEY(input, NULL, reject_pem_password, NULL);
    loaded.mlkem = PEM_read_bio_PUBKEY(input, NULL, reject_pem_password, NULL);
    if (loaded.x448 == NULL || loaded.mlkem == NULL) {
        print_openssl_error("Cannot parse both hybrid key components");
        goto cleanup;
    }
    if (bio_has_more_content(input)) {
        loaded.ed448 = PEM_read_bio_PUBKEY(input, NULL, reject_pem_password,
                                           NULL);
        loaded.mldsa = PEM_read_bio_PUBKEY(input, NULL, reject_pem_password,
                                           NULL);
        if (loaded.ed448 == NULL || loaded.mldsa == NULL) {
            print_openssl_error("Cannot parse the identity key components");
            goto cleanup;
        }
    }
    if (!validate_components(&loaded) ||
        !bio_remaining_is_whitespace(input)) {
        goto cleanup;
    }
    *keys = loaded;
    hybrid_keys_reset(&loaded);
    success = 1;

cleanup:
    BIO_free(input);
    hybrid_keys_cleanup(&loaded);
    return success;
}

int hybrid_load_public_keys(const char *path, HybridKeys *keys)
{
    unsigned char *pem = NULL;
    size_t pem_len = 0U;
    int success = 0;

    hybrid_keys_reset(keys);
    if (file_read_regular(path, MAX_PUBLIC_KEY_FILE_SIZE,
                          &pem, &pem_len)) {
        success = hybrid_parse_public_keys(pem, pem_len, keys);
    }
    OPENSSL_free(pem);
    return success;
}

int hybrid_load_private_keys(const char *path, HybridKeys *keys)
{
    unsigned char *pem = NULL;
    size_t pem_len = 0U;
    int success = 0;

    hybrid_keys_reset(keys);
    if (!file_read_sensitive(path, MAX_PRIVATE_KEY_FILE_SIZE,
                             &pem, &pem_len)) {
        goto cleanup;
    }
    success = parse_hybrid_private_keys(pem, pem_len, 0, 0U, keys);
    if (success && !x448_private_key_is_usable(keys->x448)) {
        hybrid_keys_cleanup(keys);
        success = 0;
    }

cleanup:
    secure_free(pem, pem_len);
    return success;
}

/* NKPR v1 holds a two-component key; v2 and v3 hold identity keys. */
static unsigned int nkpr_components(unsigned int version)
{
    return version == NKPR_VERSION ? 2U : 4U;
}

/*
 * NKPR v1 and v2 are not key-committing, so a file someone else wrote can be
 * built to open under several passwords. Only a caller that knows the file
 * is its own key accepts them; the check runs before any password is used.
 */
static int legacy_key_refused(const unsigned char *contents,
                              size_t contents_len,
                              int accept_legacy)
{
    unsigned int version =
        protected_private_key_container_version(contents, contents_len);

    if (accept_legacy != 0 || version == 0U ||
        version >= NKPR_VERSION_COMMITTED) {
        return 0;
    }
    fprintf(stderr, file_message("This private key uses an older format that is accepted only as your own key\n"));
    return 1;
}

int hybrid_load_protected_private_keys(
    const char *path,
    const unsigned char *password,
    size_t password_len,
    int accept_legacy,
    HybridKeys *keys)
{
    unsigned char *contents = NULL;
    size_t contents_len = 0U;
    int success = 0;

    hybrid_keys_reset(keys);
    if (file_read_sensitive(path, NKPR_MAX_CONTAINER_SIZE,
                            &contents, &contents_len)) {
        success = load_protected_contents(contents, contents_len, password,
                                          password_len, accept_legacy, keys);
    }
    secure_free(contents, contents_len);
    return success;
}

/* hybrid_load_protected_private_keys() on bytes already read. */
static int load_protected_contents(const unsigned char *contents,
                                   size_t contents_len,
                                   const unsigned char *password,
                                   size_t password_len,
                                   int accept_legacy,
                                   HybridKeys *keys)
{
    unsigned char *pem = NULL;
    size_t pem_len = 0U;
    unsigned int version = 0U;
    int success = 0;

    hybrid_keys_reset(keys);
    if (legacy_key_refused(contents, contents_len, accept_legacy)) {
        return HYBRID_LEGACY_KEY_REFUSED;
    }
    if (!protected_private_key_decode_version(contents, contents_len,
                                              password, password_len,
                                              &pem, &pem_len, &version)) {
        goto cleanup;
    }
    success = parse_hybrid_private_keys(pem, pem_len, 1,
                                        nkpr_components(version), keys);
    if (success && !x448_private_key_is_usable(keys->x448)) {
        hybrid_keys_cleanup(keys);
        success = 0;
    }

cleanup:
    secure_free(pem, pem_len);
    return success;
}

/*
 * Rejects the one clamped X448 scalar, four times the prime subgroup order,
 * whose public key is the all-zero point. It turns the shared secret with
 * every curve point into zero, so whether a peer key is rejected would depend
 * on the private key instead of the peer key alone.
 */
static int x448_private_key_is_usable(EVP_PKEY *key)
{
    unsigned char public_key[X448_PUBLIC_KEY_SIZE];
    unsigned char bits = 0U;
    size_t length = sizeof(public_key);
    size_t index;

    if (EVP_PKEY_get_raw_public_key(key, public_key, &length) != 1 ||
        length != sizeof(public_key)) {
        print_openssl_error("Cannot read the recipient X448 public key");
        return 0;
    }
    for (index = 0U; index < sizeof(public_key); ++index) {
        bits |= public_key[index];
    }
    if (bits == 0U) {
        fprintf(stderr, file_message("The X448 private key is degenerate and cannot be used\n"));
        return 0;
    }
    return 1;
}

/*
 * Reads the key file once and picks the format from those bytes: an NKPR
 * container by its magic, otherwise plaintext PEM. The file name never
 * decides, and the bytes checked are the bytes decrypted or parsed.
 */
int hybrid_load_decryption_keys(
    const char *path,
    const unsigned char *password,
    size_t password_len,
    int accept_legacy,
    HybridKeys *keys)
{
    unsigned char *contents = NULL;
    unsigned char *pem = NULL;
    size_t contents_len = 0U;
    size_t pem_len = 0U;
    unsigned int version = 0U;
    int loaded = 0;

    hybrid_keys_reset(keys);
    if (!file_read_sensitive(path, NKPR_MAX_CONTAINER_SIZE,
                             &contents, &contents_len)) {
        goto cleanup;
    }
    if (private_key_data_is_protected(contents, contents_len)) {
        if (legacy_key_refused(contents, contents_len, accept_legacy)) {
            loaded = HYBRID_LEGACY_KEY_REFUSED;
            goto cleanup;
        }
        if (password == NULL || password_len == 0U) {
            fprintf(stderr, file_message("A password is required for this private key\n"));
            goto cleanup;
        }
        loaded = protected_private_key_decode_version(
                     contents, contents_len, password, password_len,
                     &pem, &pem_len, &version) &&
                 parse_hybrid_private_keys(pem, pem_len, 1,
                                           nkpr_components(version), keys);
    } else if (contents_len > MAX_PRIVATE_KEY_FILE_SIZE) {
        fprintf(stderr, file_message("Sensitive input exceeds the size limit\n"));
    } else {
        loaded = parse_hybrid_private_keys(contents, contents_len, 0, 0U,
                                           keys);
    }

cleanup:
    secure_free(pem, pem_len);
    secure_free(contents, contents_len);
    if (loaded == 1 && !x448_private_key_is_usable(keys->x448)) {
        hybrid_keys_cleanup(keys);
        return 0;
    }
    return loaded;
}

static int x448_derive(EVP_PKEY *private_key,
                       EVP_PKEY *peer_public_key,
                       unsigned char **shared_secret,
                       size_t *shared_secret_len)
{
    EVP_PKEY_CTX *context = NULL;
    unsigned char *secret = NULL;
    size_t secret_capacity = 0U;
    size_t secret_len = 0U;
    int success = 0;

    if (shared_secret == NULL || shared_secret_len == NULL ||
        private_key == NULL || peer_public_key == NULL) {
        fprintf(stderr, file_message("Invalid X448 derivation request\n"));
        return 0;
    }
    *shared_secret = NULL;
    *shared_secret_len = 0U;
    context = EVP_PKEY_CTX_new_from_pkey(NULL, private_key, NULL);
    if (context == NULL) {
        print_openssl_error("Cannot create X448 derivation context");
        goto cleanup;
    }
    if (EVP_PKEY_derive_init(context) <= 0 ||
        EVP_PKEY_derive_set_peer(context, peer_public_key) <= 0) {
        print_openssl_error("Cannot initialize X448 key agreement");
        goto cleanup;
    }
    if (EVP_PKEY_derive(context, NULL, &secret_capacity) <= 0) {
        print_openssl_error("Cannot query X448 shared-secret size");
        goto cleanup;
    }
    if (secret_capacity != X448_SHARED_SECRET_SIZE ||
        secret_capacity > X448_MAX_SHARED_SECRET_SIZE) {
        fprintf(stderr, file_message("OpenSSL returned an invalid X448 secret size\n"));
        goto cleanup;
    }

    secret = OPENSSL_malloc(secret_capacity);
    if (secret == NULL) {
        print_openssl_error("Cannot allocate X448 shared-secret buffer");
        goto cleanup;
    }
    secret_len = secret_capacity;
    if (EVP_PKEY_derive(context, secret, &secret_len) <= 0 ||
        secret_len != X448_SHARED_SECRET_SIZE) {
        print_openssl_error("X448 key agreement failed");
        goto cleanup;
    }

    *shared_secret = secret;
    *shared_secret_len = secret_len;
    secret = NULL;
    success = 1;

cleanup:
    secure_free(secret, secret_capacity);
    EVP_PKEY_CTX_free(context);
    return success;
}

int hybrid_x448_encapsulate(
    EVP_PKEY *recipient_public_key,
    unsigned char ephemeral_public[X448_PUBLIC_KEY_SIZE],
    unsigned char **shared_secret,
    size_t *shared_secret_len)
{
    EVP_PKEY *ephemeral_key = NULL;
    size_t public_len = 0U;
    int success = 0;

    if (ephemeral_public == NULL || shared_secret == NULL ||
        shared_secret_len == NULL) {
        fprintf(stderr, file_message("Invalid X448 encapsulation output request\n"));
        return 0;
    }
    if (!validate_key(recipient_public_key, X448_ALGORITHM_NAME,
                      "Hybrid recipient public key") ||
        !validate_x448_public_encoding(recipient_public_key)) {
        return 0;
    }
    ephemeral_key = generate_key(X448_ALGORITHM_NAME);
    if (ephemeral_key == NULL) {
        goto cleanup;
    }
    if (EVP_PKEY_get_raw_public_key(ephemeral_key, NULL, &public_len) != 1 ||
        public_len != X448_PUBLIC_KEY_SIZE) {
        print_openssl_error("Cannot query X448 ephemeral public key");
        goto cleanup;
    }
    if (EVP_PKEY_get_raw_public_key(ephemeral_key, ephemeral_public,
                                    &public_len) != 1 ||
        public_len != X448_PUBLIC_KEY_SIZE) {
        print_openssl_error("Cannot export X448 ephemeral public key");
        goto cleanup;
    }
    if (!x448_derive(ephemeral_key, recipient_public_key,
                     shared_secret, shared_secret_len)) {
        goto cleanup;
    }
    success = 1;

cleanup:
    EVP_PKEY_free(ephemeral_key);
    return success;
}

int hybrid_x448_decapsulate(
    EVP_PKEY *recipient_private_key,
    const unsigned char ephemeral_public[X448_PUBLIC_KEY_SIZE],
    size_t ephemeral_public_len,
    unsigned char **shared_secret,
    size_t *shared_secret_len)
{
    EVP_PKEY *ephemeral_key = NULL;
    int success = 0;

    if (ephemeral_public == NULL || shared_secret == NULL ||
        shared_secret_len == NULL) {
        fprintf(stderr, file_message("Invalid X448 decapsulation request\n"));
        return 0;
    }
    if (!validate_key(recipient_private_key, X448_ALGORITHM_NAME,
                      "Hybrid recipient private key")) {
        return 0;
    }
    if (ephemeral_public_len != X448_PUBLIC_KEY_SIZE) {
        fprintf(stderr, file_message("Invalid X448 ephemeral public-key length\n"));
        return 0;
    }
    if (!x448_public_is_canonical(ephemeral_public)) {
        fprintf(stderr, file_message("Non-canonical X448 public key\n"));
        return 0;
    }
    ephemeral_key = EVP_PKEY_new_raw_public_key_ex(
        NULL, X448_ALGORITHM_NAME, NULL,
        ephemeral_public, ephemeral_public_len);
    if (ephemeral_key == NULL) {
        print_openssl_error("Cannot import X448 ephemeral public key");
        goto cleanup;
    }
    if (!x448_derive(recipient_private_key, ephemeral_key,
                     shared_secret, shared_secret_len)) {
        goto cleanup;
    }
    success = 1;

cleanup:
    EVP_PKEY_free(ephemeral_key);
    return success;
}

int hybrid_derive_aes256_key(
    const unsigned char *x448_secret,
    size_t x448_secret_len,
    const unsigned char *mlkem_secret,
    size_t mlkem_secret_len,
    const unsigned char *salt,
    size_t salt_len,
    unsigned char output_key[AES256_KEY_SIZE])
{
    static char digest_name[] = "SHA512";
    static unsigned char info[] =
        "NekoKEM v2 HYBRID-X448-MLKEM1024/HKDF-SHA512/AES-256-GCM";
    EVP_KDF *algorithm = NULL;
    EVP_KDF_CTX *context = NULL;
    OSSL_PARAM parameters[5];
    OSSL_PARAM *parameter = parameters;
    unsigned char *combined_secret = NULL;
    size_t combined_len;
    int success = 0;

    if (output_key == NULL) {
        fprintf(stderr, file_message("Invalid hybrid key-derivation output\n"));
        return 0;
    }
    secure_mem_clear(output_key, AES256_KEY_SIZE);

    if (x448_secret == NULL || mlkem_secret == NULL || salt == NULL ||
        x448_secret_len != X448_SHARED_SECRET_SIZE ||
        mlkem_secret_len != KEM_SHARED_SECRET_SIZE || salt_len == 0U) {
        fprintf(stderr, file_message("Invalid hybrid key-derivation input lengths\n"));
        goto cleanup;
    }
    if (x448_secret_len > SIZE_MAX - mlkem_secret_len) {
        fprintf(stderr, file_message("Hybrid shared-secret length overflows\n"));
        goto cleanup;
    }
    combined_len = x448_secret_len + mlkem_secret_len;
    if (combined_len == 0U) {
        fprintf(stderr, file_message("Hybrid shared secret is empty\n"));
        goto cleanup;
    }
    combined_secret = OPENSSL_malloc(combined_len);
    if (combined_secret == NULL) {
        print_openssl_error("Cannot allocate hybrid shared secret");
        goto cleanup;
    }
    memcpy(combined_secret, x448_secret, x448_secret_len);
    memcpy(combined_secret + x448_secret_len,
           mlkem_secret, mlkem_secret_len);

    algorithm = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (algorithm == NULL) {
        print_openssl_error("Cannot fetch HKDF for hybrid mode");
        goto cleanup;
    }
    context = EVP_KDF_CTX_new(algorithm);
    if (context == NULL) {
        print_openssl_error("Cannot create hybrid HKDF context");
        goto cleanup;
    }

    *parameter++ = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, digest_name, 0U);
    *parameter++ = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, combined_secret, combined_len);
    *parameter++ = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    *parameter++ = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO, info, sizeof(info) - 1U);
    *parameter = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(context, output_key, AES256_KEY_SIZE,
                       parameters) <= 0) {
        print_openssl_error("HKDF-SHA512 derivation failed");
        goto cleanup;
    }
    success = 1;

cleanup:
    if (success == 0) {
        secure_mem_clear(output_key, AES256_KEY_SIZE);
    }
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(algorithm);
    secure_free(combined_secret,
                combined_secret == NULL ? 0U : combined_len);
    return success;
}
