#include <jni.h>

#include "nekokem.h"
#include "nekokem_internal.h"

#include <openssl/crypto.h>

#include <stddef.h>

#define PASSWORD_JNI_MAX_SIZE 1024U

enum PasswordJniResult {
    PASSWORD_JNI_CORE_ERROR = 0,
    PASSWORD_JNI_SUCCESS = 1,
    PASSWORD_JNI_INVALID_ARGUMENT = -1,
    PASSWORD_JNI_ALLOCATION_ERROR = -2,
    PASSWORD_JNI_JAVA_EXCEPTION = -3
};

typedef struct PasswordJniPath {
    jstring source;
    const char *value;
} PasswordJniPath;

static int password_path_acquire(JNIEnv *env,
                                 jstring source,
                                 PasswordJniPath *path)
{
    path->source = source;
    path->value = NULL;
    if (source == NULL) {
        return PASSWORD_JNI_INVALID_ARGUMENT;
    }
    path->value = (*env)->GetStringUTFChars(env, source, NULL);
    if (path->value == NULL) {
        return (*env)->ExceptionCheck(env) == JNI_TRUE
                   ? PASSWORD_JNI_JAVA_EXCEPTION
                   : PASSWORD_JNI_ALLOCATION_ERROR;
    }
    return PASSWORD_JNI_SUCCESS;
}

static void password_path_release(JNIEnv *env, PasswordJniPath *path)
{
    if (path->value != NULL) {
        (*env)->ReleaseStringUTFChars(env, path->source, path->value);
    }
    path->source = NULL;
    path->value = NULL;
}

static int password_bytes_copy(JNIEnv *env,
                               jbyteArray source,
                               unsigned char **password,
                               size_t *password_len)
{
    unsigned char *copy = NULL;
    jsize java_len;
    size_t native_len;

    *password = NULL;
    *password_len = 0U;
    if (source == NULL) {
        return PASSWORD_JNI_INVALID_ARGUMENT;
    }
    java_len = (*env)->GetArrayLength(env, source);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        return PASSWORD_JNI_JAVA_EXCEPTION;
    }
    if (java_len <= 0) {
        return PASSWORD_JNI_INVALID_ARGUMENT;
    }
    native_len = (size_t)java_len;
    if (native_len > PASSWORD_JNI_MAX_SIZE) {
        return PASSWORD_JNI_INVALID_ARGUMENT;
    }
    copy = OPENSSL_malloc(native_len);
    if (copy == NULL) {
        return PASSWORD_JNI_ALLOCATION_ERROR;
    }
    (*env)->GetByteArrayRegion(env, source, 0, java_len, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        OPENSSL_clear_free(copy, native_len);
        return PASSWORD_JNI_JAVA_EXCEPTION;
    }
    *password = copy;
    *password_len = native_len;
    return PASSWORD_JNI_SUCCESS;
}

/* replace == 0 never overwrites existing key files; see nekokem.h. */
static jint generate_keypair(JNIEnv *env,
                             jstring public_key_path,
                             jstring private_key_path,
                             jbyteArray password_array,
                             int replace)
{
    PasswordJniPath public_path = {0};
    PasswordJniPath private_path = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result = PASSWORD_JNI_INVALID_ARGUMENT;

    result = password_path_acquire(env, public_key_path, &public_path);
    if (result != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    result = password_path_acquire(env, private_key_path, &private_path);
    if (result != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    result = password_bytes_copy(env, password_array,
                                 &password, &password_len);
    if (result != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    result = (replace != 0 ? nekokem_replace_keypair
                           : nekokem_generate_keypair)(public_path.value,
                                                       private_path.value,
                                                       password,
                                                       password_len) == 1
                 ? PASSWORD_JNI_SUCCESS
                 : PASSWORD_JNI_CORE_ERROR;

cleanup:
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &private_path);
    password_path_release(env, &public_path);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeGenerateKeypairWithPassword(
    JNIEnv *env,
    jobject bridge,
    jstring public_key_path,
    jstring private_key_path,
    jbyteArray password_array)
{
    (void)bridge;
    return generate_keypair(env, public_key_path, private_key_path,
                            password_array, 0);
}

JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeReplaceKeypairWithPassword(
    JNIEnv *env,
    jobject bridge,
    jstring public_key_path,
    jstring private_key_path,
    jbyteArray password_array)
{
    (void)bridge;
    return generate_keypair(env, public_key_path, private_key_path,
                            password_array, 1);
}

static jint check_private_key_password(JNIEnv *env,
                                       jstring private_key_path,
                                       jbyteArray password_array)
{
    PasswordJniPath private_path = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result = PASSWORD_JNI_INVALID_ARGUMENT;

    result = password_path_acquire(env, private_key_path, &private_path);
    if (result != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    result = password_bytes_copy(env, password_array,
                                 &password, &password_len);
    if (result != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    /* Only this device's key and a key the user imports as their own are
     * checked here, so NKPR v1 and v2 are accepted; see
     * docs/key-commitment.md. */
    result = nekokem_check_private_key_password_flags(
                 private_path.value, password, password_len,
                 NEKOKEM_PRIVATE_KEY_LEGACY) == 1
                 ? PASSWORD_JNI_SUCCESS
                 : PASSWORD_JNI_CORE_ERROR;

cleanup:
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &private_path);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeCheckPassword(
    JNIEnv *env,
    jobject bridge,
    jstring private_key_path,
    jbyteArray password_array)
{
    (void)bridge;
    return check_private_key_password(env, private_key_path,
                                      password_array);
}

JNIEXPORT jstring JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativePrivateKeyFingerprint(
    JNIEnv *env,
    jobject bridge,
    jstring private_key_path,
    jbyteArray password_array,
    jboolean own_key)
{
    PasswordJniPath private_path = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    char fingerprint[NEKOKEM_FINGERPRINT_STRING_SIZE] = {0};
    jstring result = NULL;
    int status;

    (void)bridge;
    status = password_path_acquire(env, private_key_path,
                                   &private_path);
    if (status != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    status = password_bytes_copy(env, password_array,
                                 &password, &password_len);
    if (status != PASSWORD_JNI_SUCCESS) {
        goto cleanup;
    }
    /* A temporary private key may come from someone else: Core refuses
     * NKPR v1 and v2 for it before the password is used. */
    if (nekokem_internal_private_key_fingerprint(
            private_path.value, password, password_len,
            own_key == JNI_TRUE ? NEKOKEM_PRIVATE_KEY_LEGACY : 0U,
            fingerprint, sizeof(fingerprint)) != 1) {
        goto cleanup;
    }
    result = (*env)->NewStringUTF(env, fingerprint);

cleanup:
    OPENSSL_cleanse(fingerprint, sizeof(fingerprint));
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &private_path);
    return result;
}

/*
 * Adds Ed448 and ML-DSA-87 keys to an NKPR v1 key pair, keeping its
 * encryption keys and password, and replaces both files atomically.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeUpgradeToIdentityKeys(
    JNIEnv *env,
    jobject bridge,
    jstring public_key_path,
    jstring private_key_path,
    jbyteArray password_array)
{
    PasswordJniPath public_path = {0};
    PasswordJniPath private_path = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result;

    (void)bridge;
    result = password_path_acquire(env, public_key_path, &public_path);
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_path_acquire(env, private_key_path, &private_path);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_bytes_copy(env, password_array,
                                     &password, &password_len);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = nekokem_upgrade_to_identity_keys(public_path.value,
                                                  private_path.value,
                                                  password,
                                                  password_len) == 1
                     ? PASSWORD_JNI_SUCCESS
                     : PASSWORD_JNI_CORE_ERROR;
    }
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &private_path);
    password_path_release(env, &public_path);
    return (jint)result;
}

/* NKPR v1 or v2 by the file's header; no password is used. */
JNIEXPORT jboolean JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativePrivateKeyIsLegacy(
    JNIEnv *env,
    jobject bridge,
    jstring private_key_path)
{
    PasswordJniPath private_path = {0};
    jboolean legacy = JNI_FALSE;

    (void)bridge;
    if (password_path_acquire(env, private_key_path, &private_path) ==
        PASSWORD_JNI_SUCCESS) {
        legacy = nekokem_private_key_is_legacy(private_path.value) == 1
                     ? JNI_TRUE
                     : JNI_FALSE;
    }
    password_path_release(env, &private_path);
    return legacy;
}

/*
 * Rewrites this device's NKPR v2 key pair as NKPR v3 with the same keys and
 * password. An NKPR v3 key is checked and left as it is.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeUpdatePrivateKeyFormat(
    JNIEnv *env,
    jobject bridge,
    jstring public_key_path,
    jstring private_key_path,
    jbyteArray password_array)
{
    PasswordJniPath public_path = {0};
    PasswordJniPath private_path = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result;

    (void)bridge;
    result = password_path_acquire(env, public_key_path, &public_path);
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_path_acquire(env, private_key_path, &private_path);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_bytes_copy(env, password_array,
                                     &password, &password_len);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        /* Only the app's own key pair is passed here. */
        result = nekokem_update_private_key_format(
                     public_path.value, private_path.value, password,
                     password_len, NEKOKEM_PRIVATE_KEY_LEGACY) == 1
                     ? PASSWORD_JNI_SUCCESS
                     : PASSWORD_JNI_CORE_ERROR;
    }
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &private_path);
    password_path_release(env, &public_path);
    return (jint)result;
}

/*
 * Rewrites this device's identity key pair as NKPR v3 protected by the new
 * password; the keys stay the same.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeChangePrivateKeyPassword(
    JNIEnv *env,
    jobject bridge,
    jstring public_key_path,
    jstring private_key_path,
    jbyteArray old_password_array,
    jbyteArray new_password_array)
{
    PasswordJniPath public_path = {0};
    PasswordJniPath private_path = {0};
    unsigned char *old_password = NULL;
    unsigned char *new_password = NULL;
    size_t old_password_len = 0U;
    size_t new_password_len = 0U;
    int result;

    (void)bridge;
    result = password_path_acquire(env, public_key_path, &public_path);
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_path_acquire(env, private_key_path, &private_path);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_bytes_copy(env, old_password_array,
                                     &old_password, &old_password_len);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_bytes_copy(env, new_password_array,
                                     &new_password, &new_password_len);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        /* Only the app's own key pair is passed here. */
        result = nekokem_change_private_key_password(
                     public_path.value, private_path.value, old_password,
                     old_password_len, new_password, new_password_len,
                     NEKOKEM_PRIVATE_KEY_LEGACY) == 1
                     ? PASSWORD_JNI_SUCCESS
                     : PASSWORD_JNI_CORE_ERROR;
    }
    OPENSSL_clear_free(new_password, new_password_len);
    OPENSSL_clear_free(old_password, old_password_len);
    password_path_release(env, &private_path);
    password_path_release(env, &public_path);
    return (jint)result;
}

/*
 * Writes this device's private key as NKPR v2 (v1 for a two-component key),
 * which NekoKEM 5.2 and earlier read, protected by the same password.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeExportPrivateKeyLegacy(
    JNIEnv *env,
    jobject bridge,
    jstring private_key_path,
    jbyteArray password_array,
    jstring output_path)
{
    PasswordJniPath private_path = {0};
    PasswordJniPath output = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result;

    (void)bridge;
    result = password_path_acquire(env, private_key_path, &private_path);
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_path_acquire(env, output_path, &output);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = password_bytes_copy(env, password_array,
                                     &password, &password_len);
    }
    if (result == PASSWORD_JNI_SUCCESS) {
        result = nekokem_export_private_key_legacy(
                     private_path.value, password, password_len,
                     output.value, NEKOKEM_PRIVATE_KEY_LEGACY) == 1
                     ? PASSWORD_JNI_SUCCESS
                     : PASSWORD_JNI_CORE_ERROR;
    }
    OPENSSL_clear_free(password, password_len);
    password_path_release(env, &output);
    password_path_release(env, &private_path);
    return (jint)result;
}
