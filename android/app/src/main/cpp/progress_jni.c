#include <jni.h>

#include "nekokem.h"

#include <openssl/crypto.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define PROGRESS_JNI_PASSWORD_MAX_SIZE 1024U

enum ProgressJniResult {
    PROGRESS_JNI_CORE_ERROR = 0,
    PROGRESS_JNI_SUCCESS = 1,
    PROGRESS_JNI_INVALID_ARGUMENT = -1,
    PROGRESS_JNI_ALLOCATION_ERROR = -2,
    PROGRESS_JNI_JAVA_EXCEPTION = -3,
    PROGRESS_JNI_CANCELLED = -5
};

typedef struct ProgressJniPath {
    jstring source;
    const char *value;
} ProgressJniPath;

typedef struct ProgressJniCallback {
    JNIEnv *env;
    jobject callback;
    jmethodID method;
    int java_exception;
} ProgressJniCallback;

static int progress_path_acquire(JNIEnv *env,
                                 jstring source,
                                 ProgressJniPath *path)
{
    path->source = source;
    path->value = NULL;
    if (source == NULL) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    path->value = (*env)->GetStringUTFChars(env, source, NULL);
    if (path->value == NULL) {
        return (*env)->ExceptionCheck(env) == JNI_TRUE
                   ? PROGRESS_JNI_JAVA_EXCEPTION
                   : PROGRESS_JNI_ALLOCATION_ERROR;
    }
    return PROGRESS_JNI_SUCCESS;
}

static void progress_path_release(JNIEnv *env, ProgressJniPath *path)
{
    if (path->value != NULL) {
        (*env)->ReleaseStringUTFChars(env, path->source, path->value);
    }
    path->source = NULL;
    path->value = NULL;
}

static int progress_password_copy(JNIEnv *env,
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
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    java_len = (*env)->GetArrayLength(env, source);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        return PROGRESS_JNI_JAVA_EXCEPTION;
    }
    if (java_len <= 0) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    native_len = (size_t)java_len;
    if (native_len > PROGRESS_JNI_PASSWORD_MAX_SIZE) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    copy = OPENSSL_malloc(native_len);
    if (copy == NULL) {
        return PROGRESS_JNI_ALLOCATION_ERROR;
    }
    (*env)->GetByteArrayRegion(env, source, 0, java_len, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        OPENSSL_clear_free(copy, native_len);
        return PROGRESS_JNI_JAVA_EXCEPTION;
    }
    *password = copy;
    *password_len = native_len;
    return PROGRESS_JNI_SUCCESS;
}

/*
 * Copies an optional UTF-8 file name to a NUL-terminated string. NULL, an
 * oversized name or one Core cannot record leaves *name NULL, so the file
 * simply records no name.
 */
static int original_name_copy(JNIEnv *env, jbyteArray source, char **name)
{
    char *copy;
    jsize java_len;

    *name = NULL;
    if (source == NULL) {
        return PROGRESS_JNI_SUCCESS;
    }
    java_len = (*env)->GetArrayLength(env, source);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        return PROGRESS_JNI_JAVA_EXCEPTION;
    }
    if (java_len <= 0 || (size_t)java_len > NEKOKEM_ORIGINAL_NAME_MAX) {
        return PROGRESS_JNI_SUCCESS;
    }
    copy = OPENSSL_zalloc((size_t)java_len + 1U);
    if (copy == NULL) {
        return PROGRESS_JNI_ALLOCATION_ERROR;
    }
    (*env)->GetByteArrayRegion(env, source, 0, java_len, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        OPENSSL_clear_free(copy, (size_t)java_len + 1U);
        return PROGRESS_JNI_JAVA_EXCEPTION;
    }
    if (!nekokem_original_name_is_valid(copy)) {
        OPENSSL_clear_free(copy, (size_t)java_len + 1U);
        return PROGRESS_JNI_SUCCESS;
    }
    *name = copy;
    return PROGRESS_JNI_SUCCESS;
}

static void original_name_free(char *name)
{
    if (name != NULL) {
        OPENSSL_clear_free(name, strlen(name) + 1U);
    }
}

static int progress_callback_prepare(JNIEnv *env,
                                     jobject callback,
                                     ProgressJniCallback *context)
{
    jclass callback_class = NULL;

    context->env = env;
    context->callback = callback;
    context->method = NULL;
    context->java_exception = 0;
    if (callback == NULL) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    callback_class = (*env)->GetObjectClass(env, callback);
    if (callback_class == NULL) {
        return (*env)->ExceptionCheck(env) == JNI_TRUE
                   ? PROGRESS_JNI_JAVA_EXCEPTION
                   : PROGRESS_JNI_ALLOCATION_ERROR;
    }
    context->method = (*env)->GetMethodID(
        env, callback_class, "onProgress", "(JJ)Z");
    (*env)->DeleteLocalRef(env, callback_class);
    if (context->method == NULL) {
        return (*env)->ExceptionCheck(env) == JNI_TRUE
                   ? PROGRESS_JNI_JAVA_EXCEPTION
                   : PROGRESS_JNI_INVALID_ARGUMENT;
    }
    return PROGRESS_JNI_SUCCESS;
}

static int progress_callback_bridge(uint64_t processed_bytes,
                                    uint64_t total_bytes,
                                    void *user_data)
{
    ProgressJniCallback *context = user_data;
    jboolean should_continue;

    if (context == NULL || context->env == NULL ||
        context->callback == NULL || context->method == NULL ||
        context->java_exception != 0) {
        return 0;
    }
    should_continue = (*context->env)->CallBooleanMethod(
        context->env, context->callback, context->method,
        (jlong)processed_bytes, (jlong)total_bytes);
    if ((*context->env)->ExceptionCheck(context->env) == JNI_TRUE) {
        context->java_exception = 1;
        return 0;
    }
    return should_continue == JNI_TRUE;
}

static jint signature_result_to_jni(int core_result,
                                    const ProgressJniCallback *callback);

static jint progress_result_to_jni(int core_result,
                                   const ProgressJniCallback *callback)
{
    if (callback->java_exception != 0) {
        return (jint)PROGRESS_JNI_JAVA_EXCEPTION;
    }
    if (core_result == NEKOKEM_OPERATION_SUCCESS) {
        return (jint)PROGRESS_JNI_SUCCESS;
    }
    if (core_result == NEKOKEM_OPERATION_CANCELLED) {
        return (jint)PROGRESS_JNI_CANCELLED;
    }
    return (jint)PROGRESS_JNI_CORE_ERROR;
}

JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeEncryptFileWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jstring public_key_path,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath public_path = {0};
    ProgressJniCallback progress = {0};
    int result = PROGRESS_JNI_INVALID_ARGUMENT;
    int core_result;

    (void)bridge;
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, public_key_path, &public_path);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    core_result = nekokem_encrypt_file_with_progress(
        input.value, output.value, public_path.value,
        progress_callback_bridge, &progress);
    result = (int)progress_result_to_jni(core_result, &progress);

cleanup:
    progress_path_release(env, &public_path);
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    return (jint)result;
}

/*
 * Encrypts once for every listed public key (an NKEM v4 container). Core
 * validates each key and rejects an empty list, more than
 * NEKOKEM_MAX_RECIPIENTS keys and duplicates; JNI only converts the paths.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeEncryptFileMultiWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jobjectArray public_key_paths,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath keys[NEKOKEM_MAX_RECIPIENTS];
    const char *key_values[NEKOKEM_MAX_RECIPIENTS];
    ProgressJniCallback progress = {0};
    jsize count = 0;
    jsize acquired = 0;
    jsize index;
    int result = PROGRESS_JNI_INVALID_ARGUMENT;
    int core_result;

    (void)bridge;
    for (index = 0; index < (jsize)NEKOKEM_MAX_RECIPIENTS; ++index) {
        keys[index].source = NULL;
        keys[index].value = NULL;
        key_values[index] = NULL;
    }
    if (public_key_paths == NULL) {
        goto cleanup;
    }
    count = (*env)->GetArrayLength(env, public_key_paths);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        result = PROGRESS_JNI_JAVA_EXCEPTION;
        goto cleanup;
    }
    if (count <= 0 || (size_t)count > NEKOKEM_MAX_RECIPIENTS) {
        result = PROGRESS_JNI_INVALID_ARGUMENT;
        goto cleanup;
    }
    /* One local reference per recipient path, plus the method lookup. */
    if ((*env)->EnsureLocalCapacity(env, count + 8) != 0) {
        result = (*env)->ExceptionCheck(env) == JNI_TRUE
                     ? PROGRESS_JNI_JAVA_EXCEPTION
                     : PROGRESS_JNI_ALLOCATION_ERROR;
        goto cleanup;
    }
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    for (index = 0; index < count; ++index) {
        jstring path = (jstring)(*env)->GetObjectArrayElement(
            env, public_key_paths, index);

        if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
            if (path != NULL) {
                (*env)->DeleteLocalRef(env, path);
            }
            result = PROGRESS_JNI_JAVA_EXCEPTION;
            goto cleanup;
        }
        /* Owns the local reference from here; cleanup releases both. */
        acquired = index + 1;
        result = progress_path_acquire(env, path, &keys[index]);
        if (result != PROGRESS_JNI_SUCCESS) {
            goto cleanup;
        }
        key_values[index] = keys[index].value;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    core_result = nekokem_encrypt_file_multi_with_progress(
        input.value, output.value, key_values, (size_t)count,
        progress_callback_bridge, &progress);
    result = (int)progress_result_to_jni(core_result, &progress);

cleanup:
    for (index = 0; index < acquired; ++index) {
        jstring source = keys[index].source;

        progress_path_release(env, &keys[index]);
        if (source != NULL) {
            (*env)->DeleteLocalRef(env, source);
        }
    }
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeDecryptFileWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jstring private_key_path,
    jbyteArray password_array,
    jboolean own_key,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath private_path = {0};
    ProgressJniCallback progress = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    int result = PROGRESS_JNI_INVALID_ARGUMENT;
    int core_result;

    (void)bridge;
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, private_key_path, &private_path);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_password_copy(env, password_array,
                                    &password, &password_len);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    {
        /* NKPR v1 and v2 open only as this device's own key; a temporary
         * private key may come from someone else. See
         * docs/key-commitment.md. */
        NekoKEMVerifyPolicy policy;

        memset(&policy, 0, sizeof(policy));
        policy.struct_size = sizeof(policy);
        policy.flags = own_key == JNI_TRUE ? NEKOKEM_VERIFY_LEGACY_PRIVATE_KEY
                                           : 0U;
        core_result = nekokem_decrypt_file_verified_with_progress(
            input.value, output.value, private_path.value,
            password, password_len, &policy, NULL,
            progress_callback_bridge, &progress);
        if (core_result != NEKOKEM_OPERATION_SUCCESS &&
            core_result != NEKOKEM_OPERATION_CANCELLED &&
            core_result != NEKOKEM_ERROR_LEGACY_PRIVATE_KEY) {
            core_result = NEKOKEM_OPERATION_ERROR;
        }
    }
    result = (int)signature_result_to_jni(core_result, &progress);

cleanup:
    OPENSSL_clear_free(password, password_len);
    progress_path_release(env, &private_path);
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    return (jint)result;
}

/*
 * Converts a Java String[] of key paths into borrowed UTF-8 values. On
 * failure the caller still releases the first *acquired entries.
 */
static int progress_paths_acquire(JNIEnv *env,
                                  jobjectArray sources,
                                  jsize minimum,
                                  size_t maximum,
                                  ProgressJniPath *paths,
                                  const char **values,
                                  jsize *count,
                                  jsize *acquired)
{
    jsize index;

    *count = 0;
    *acquired = 0;
    if (sources == NULL) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    *count = (*env)->GetArrayLength(env, sources);
    if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
        return PROGRESS_JNI_JAVA_EXCEPTION;
    }
    if (*count < minimum || (size_t)*count > maximum) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    if ((*env)->EnsureLocalCapacity(env, *count + 8) != 0) {
        return (*env)->ExceptionCheck(env) == JNI_TRUE
                   ? PROGRESS_JNI_JAVA_EXCEPTION
                   : PROGRESS_JNI_ALLOCATION_ERROR;
    }
    for (index = 0; index < *count; ++index) {
        jstring path = (jstring)(*env)->GetObjectArrayElement(env, sources, index);
        int result;

        if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
            if (path != NULL) {
                (*env)->DeleteLocalRef(env, path);
            }
            return PROGRESS_JNI_JAVA_EXCEPTION;
        }
        *acquired = index + 1;
        result = progress_path_acquire(env, path, &paths[index]);
        if (result != PROGRESS_JNI_SUCCESS) {
            return result;
        }
        values[index] = paths[index].value;
    }
    return PROGRESS_JNI_SUCCESS;
}

/*
 * Copies up to [maximum] trusted signer paths into native memory, dropping
 * each Java reference at once: older ART caps local references at 512, and
 * a user may trust every saved contact plus this device's key.
 */
static int progress_path_copies_acquire(JNIEnv *env,
                                        jobjectArray sources,
                                        size_t maximum,
                                        char **values,
                                        jsize *count)
{
    jsize index;

    *count = 0;
    if (sources == NULL) {
        return PROGRESS_JNI_INVALID_ARGUMENT;
    }
    {
        jsize length = (*env)->GetArrayLength(env, sources);

        if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
            return PROGRESS_JNI_JAVA_EXCEPTION;
        }
        if (length < 0 || (size_t)length > maximum) {
            return PROGRESS_JNI_INVALID_ARGUMENT;
        }
        for (index = 0; index < length; ++index) {
            jstring path = (jstring)(*env)->GetObjectArrayElement(env, sources, index);
            const char *chars;
            size_t size;

            if ((*env)->ExceptionCheck(env) == JNI_TRUE || path == NULL) {
                if (path != NULL) {
                    (*env)->DeleteLocalRef(env, path);
                }
                return (*env)->ExceptionCheck(env) == JNI_TRUE
                           ? PROGRESS_JNI_JAVA_EXCEPTION
                           : PROGRESS_JNI_INVALID_ARGUMENT;
            }
            chars = (*env)->GetStringUTFChars(env, path, NULL);
            if (chars == NULL) {
                (*env)->DeleteLocalRef(env, path);
                return (*env)->ExceptionCheck(env) == JNI_TRUE
                           ? PROGRESS_JNI_JAVA_EXCEPTION
                           : PROGRESS_JNI_ALLOCATION_ERROR;
            }
            size = strlen(chars) + 1U;
            values[index] = malloc(size);
            if (values[index] != NULL) {
                memcpy(values[index], chars, size);
            }
            (*env)->ReleaseStringUTFChars(env, path, chars);
            (*env)->DeleteLocalRef(env, path);
            if (values[index] == NULL) {
                return PROGRESS_JNI_ALLOCATION_ERROR;
            }
            *count = index + 1;
        }
    }
    return PROGRESS_JNI_SUCCESS;
}

static void progress_path_copies_release(char **values, jsize count)
{
    jsize index;

    for (index = 0; index < count; ++index) {
        free(values[index]);
        values[index] = NULL;
    }
}

static void progress_paths_release(JNIEnv *env,
                                   ProgressJniPath *paths,
                                   jsize acquired)
{
    jsize index;

    for (index = 0; index < acquired; ++index) {
        jstring source = paths[index].source;

        progress_path_release(env, &paths[index]);
        if (source != NULL) {
            (*env)->DeleteLocalRef(env, source);
        }
    }
}

/* Core's signature policy failures reach Kotlin unchanged. */
static jint signature_result_to_jni(int core_result,
                                    const ProgressJniCallback *callback)
{
    if (callback->java_exception == 0 &&
        (core_result == NEKOKEM_ERROR_SIGNATURE_INVALID ||
         core_result == NEKOKEM_ERROR_SIGNATURE_REQUIRED ||
         core_result == NEKOKEM_ERROR_SIGNER_NOT_TRUSTED ||
         core_result == NEKOKEM_ERROR_LEGACY_PRIVATE_KEY)) {
        return (jint)core_result;
    }
    return progress_result_to_jni(core_result, callback);
}

/*
 * NKEM v5 for 1 to 64 recipients, signed with the identity private key at
 * sign_key_path. A missing or two-component signing key is a Core error;
 * Core never falls back to an unsigned file.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeEncryptFileSignedWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jobjectArray public_key_paths,
    jstring sign_key_path,
    jbyteArray password_array,
    jbyteArray original_name_array,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath sign_path = {0};
    char *original_name = NULL;
    ProgressJniPath keys[NEKOKEM_MAX_RECIPIENTS] = {{0}};
    const char *key_values[NEKOKEM_MAX_RECIPIENTS] = {0};
    ProgressJniCallback progress = {0};
    NekoKEMEncryptOptions options = {0};
    NekoKEMEncryptResult written = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    jsize count = 0;
    jsize acquired = 0;
    int result;
    int core_result;

    (void)bridge;
    result = progress_paths_acquire(env, public_key_paths, 1,
                                    NEKOKEM_MAX_RECIPIENTS, keys,
                                    key_values, &count, &acquired);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, sign_key_path, &sign_path);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_password_copy(env, password_array,
                                    &password, &password_len);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = original_name_copy(env, original_name_array, &original_name);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    options.struct_size = sizeof(options);
    /* The app signs only with this device's own key, which may still be
     * NKPR v1 or v2; see docs/key-commitment.md. */
    options.flags = NEKOKEM_ENCRYPT_LEGACY_SENDER_KEY;
    options.original_name = original_name;
    options.sender_private_key_path = sign_path.value;
    options.password = password;
    options.password_len = password_len;
    written.struct_size = sizeof(written);
    core_result = nekokem_encrypt_file_v5_with_progress(
        input.value, output.value, key_values, (size_t)count, &options,
        &written, progress_callback_bridge, &progress);
    result = (int)progress_result_to_jni(core_result, &progress);
    if (result == PROGRESS_JNI_SUCCESS && written.format_version != 5) {
        result = PROGRESS_JNI_CORE_ERROR;
    }

cleanup:
    OPENSSL_clear_free(password, password_len);
    original_name_free(original_name);
    progress_path_release(env, &sign_path);
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    progress_paths_release(env, keys, acquired);
    return (jint)result;
}

/*
 * Decrypts NKEM v3, v4 or v5 and lets Core enforce the signature policy.
 * report receives {format, status, trusted signer index}; signer receives
 * the signer's fingerprint for v5, and original_name the recorded file name
 * as UTF-8 bytes when the file has one. Output is committed only after
 * every check passes.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeDecryptFileVerifiedWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jstring private_key_path,
    jbyteArray password_array,
    jboolean own_key,
    jobjectArray trusted_paths,
    jboolean require_signature,
    jstring signer_output_path,
    jintArray report,
    jobjectArray signer,
    jobjectArray original_name,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath private_path = {0};
    ProgressJniPath signer_output = {0};
    /* Trusted signers are every saved contact plus this device's key, so
     * their limit is Core's trusted-signer limit, not the recipient limit. */
    char **trusted_values = NULL;
    ProgressJniCallback progress = {0};
    NekoKEMVerifyPolicy policy = {0};
    NekoKEMVerifyResult verified = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    jsize count = 0;
    jint values[3];
    int result;
    int core_result;

    (void)bridge;
    if (report == NULL || signer == NULL || original_name == NULL ||
        (*env)->GetArrayLength(env, report) != 3 ||
        (*env)->GetArrayLength(env, signer) != 1 ||
        (*env)->GetArrayLength(env, original_name) != 1) {
        result = PROGRESS_JNI_INVALID_ARGUMENT;
        goto cleanup;
    }
    trusted_values = calloc(NEKOKEM_MAX_TRUSTED_SIGNERS, sizeof(*trusted_values));
    if (trusted_values == NULL) {
        result = PROGRESS_JNI_ALLOCATION_ERROR;
        goto cleanup;
    }
    result = progress_path_copies_acquire(env, trusted_paths,
                                          NEKOKEM_MAX_TRUSTED_SIGNERS,
                                          trusted_values, &count);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, private_key_path, &private_path);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    if (signer_output_path != NULL) {
        result = progress_path_acquire(env, signer_output_path, &signer_output);
        if (result != PROGRESS_JNI_SUCCESS) {
            goto cleanup;
        }
    }
    result = progress_password_copy(env, password_array,
                                    &password, &password_len);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    policy.struct_size = sizeof(policy);
    /* NKPR v1 and v2 open only as this device's own key; see
     * docs/key-commitment.md. */
    policy.flags = (require_signature == JNI_TRUE
                        ? NEKOKEM_VERIFY_REQUIRE_SIGNATURE : 0U) |
                   (own_key == JNI_TRUE ? NEKOKEM_VERIFY_LEGACY_PRIVATE_KEY
                                        : 0U);
    policy.trusted_signer_paths = count > 0 ? (const char *const *)trusted_values : NULL;
    policy.trusted_signer_count = (size_t)count;
    policy.signer_public_key_output_path = signer_output.value;
    verified.struct_size = sizeof(verified);
    core_result = nekokem_decrypt_file_verified_with_progress(
        input.value, output.value, private_path.value, password, password_len,
        &policy, &verified, progress_callback_bridge, &progress);
    result = (int)signature_result_to_jni(core_result, &progress);
    if (result == PROGRESS_JNI_SUCCESS) {
        jstring fingerprint = NULL;

        values[0] = (jint)verified.format_version;
        values[1] = (jint)verified.signature_status;
        values[2] = verified.signature_status == NEKOKEM_SIGNATURE_TRUSTED
                        ? (jint)verified.trusted_signer_index : -1;
        (*env)->SetIntArrayRegion(env, report, 0, 3, values);
        if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
            result = PROGRESS_JNI_JAVA_EXCEPTION;
            goto cleanup;
        }
        if (verified.format_version == 5) {
            fingerprint = (*env)->NewStringUTF(env, verified.signer_fingerprint);
            if (fingerprint == NULL) {
                result = (*env)->ExceptionCheck(env) == JNI_TRUE
                             ? PROGRESS_JNI_JAVA_EXCEPTION
                             : PROGRESS_JNI_ALLOCATION_ERROR;
                goto cleanup;
            }
            (*env)->SetObjectArrayElement(env, signer, 0, fingerprint);
            (*env)->DeleteLocalRef(env, fingerprint);
            if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
                result = PROGRESS_JNI_JAVA_EXCEPTION;
                goto cleanup;
            }
        }
        if (verified.original_name[0] != '\0') {
            /* Bytes, not NewStringUTF: JNI expects modified UTF-8. */
            jsize name_len = (jsize)strlen(verified.original_name);
            jbyteArray name = (*env)->NewByteArray(env, name_len);

            if (name == NULL) {
                result = (*env)->ExceptionCheck(env) == JNI_TRUE
                             ? PROGRESS_JNI_JAVA_EXCEPTION
                             : PROGRESS_JNI_ALLOCATION_ERROR;
                goto cleanup;
            }
            (*env)->SetByteArrayRegion(env, name, 0, name_len,
                                       (const jbyte *)verified.original_name);
            if ((*env)->ExceptionCheck(env) == JNI_FALSE) {
                (*env)->SetObjectArrayElement(env, original_name, 0, name);
            }
            (*env)->DeleteLocalRef(env, name);
            if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
                result = PROGRESS_JNI_JAVA_EXCEPTION;
            }
        }
    }

cleanup:
    OPENSSL_clear_free(password, password_len);
    OPENSSL_cleanse(&verified, sizeof(verified));
    progress_path_release(env, &signer_output);
    progress_path_release(env, &private_path);
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    if (trusted_values != NULL) {
        progress_path_copies_release(trusted_values, count);
    }
    free(trusted_values);
    return (jint)result;
}

/*
 * Encrypts an existing container again for public_key_paths with this
 * device's own key: Core decrypts and verifies it under the same policy as
 * a decryption, then writes it with a new file key, signed (v5) unless
 * unsigned_output. The decrypted data only exists in work_directory during
 * the call. report receives {input format, input signature status, trusted
 * signer index, output format}; signer the input's v5 signer fingerprint.
 */
JNIEXPORT jint JNICALL
Java_com_shixiaoshi0417_nekokem_nativecore_NativeBridge_nativeReencryptFileWithProgress(
    JNIEnv *env,
    jobject bridge,
    jstring input_path,
    jstring output_path,
    jobjectArray public_key_paths,
    jstring private_key_path,
    jbyteArray password_array,
    jobjectArray trusted_paths,
    jboolean require_signature,
    jboolean unsigned_output,
    jboolean drop_name,
    jstring work_directory,
    jintArray report,
    jobjectArray signer,
    jobject callback)
{
    ProgressJniPath input = {0};
    ProgressJniPath output = {0};
    ProgressJniPath private_path = {0};
    ProgressJniPath work = {0};
    ProgressJniPath keys[NEKOKEM_MAX_RECIPIENTS] = {{0}};
    const char *key_values[NEKOKEM_MAX_RECIPIENTS] = {0};
    char **trusted_values = NULL;
    ProgressJniCallback progress = {0};
    NekoKEMVerifyPolicy policy = {0};
    NekoKEMReencryptOptions options = {0};
    NekoKEMVerifyResult verified = {0};
    NekoKEMEncryptResult written = {0};
    unsigned char *password = NULL;
    size_t password_len = 0U;
    jsize key_count = 0;
    jsize acquired = 0;
    jsize trusted_count = 0;
    jint values[4];
    int result;
    int core_result;

    (void)bridge;
    if (report == NULL || signer == NULL ||
        (*env)->GetArrayLength(env, report) != 4 ||
        (*env)->GetArrayLength(env, signer) != 1) {
        result = PROGRESS_JNI_INVALID_ARGUMENT;
        goto cleanup;
    }
    trusted_values = calloc(NEKOKEM_MAX_TRUSTED_SIGNERS, sizeof(*trusted_values));
    if (trusted_values == NULL) {
        result = PROGRESS_JNI_ALLOCATION_ERROR;
        goto cleanup;
    }
    result = progress_path_copies_acquire(env, trusted_paths,
                                          NEKOKEM_MAX_TRUSTED_SIGNERS,
                                          trusted_values, &trusted_count);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_paths_acquire(env, public_key_paths, 1,
                                    NEKOKEM_MAX_RECIPIENTS, keys,
                                    key_values, &key_count, &acquired);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, input_path, &input);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, output_path, &output);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, private_key_path, &private_path);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_path_acquire(env, work_directory, &work);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_password_copy(env, password_array,
                                    &password, &password_len);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    result = progress_callback_prepare(env, callback, &progress);
    if (result != PROGRESS_JNI_SUCCESS) {
        goto cleanup;
    }
    policy.struct_size = sizeof(policy);
    policy.flags = require_signature == JNI_TRUE
                       ? NEKOKEM_VERIFY_REQUIRE_SIGNATURE : 0U;
    policy.trusted_signer_paths =
        trusted_count > 0 ? (const char *const *)trusted_values : NULL;
    policy.trusted_signer_count = (size_t)trusted_count;
    options.struct_size = sizeof(options);
    /* Only this device's own key re-encrypts; it may still be NKPR v1/v2. */
    options.flags = NEKOKEM_REENCRYPT_LEGACY_PRIVATE_KEY |
                    (unsigned_output == JNI_TRUE ? NEKOKEM_REENCRYPT_UNSIGNED
                                                 : 0U) |
                    (drop_name == JNI_TRUE ? NEKOKEM_REENCRYPT_DROP_NAME : 0U);
    options.private_key_path = private_path.value;
    options.password = password;
    options.password_len = password_len;
    options.policy = &policy;
    options.work_directory = work.value;
    verified.struct_size = sizeof(verified);
    written.struct_size = sizeof(written);
    core_result = nekokem_reencrypt_file_with_progress(
        input.value, output.value, key_values, (size_t)key_count, &options,
        &verified, &written, progress_callback_bridge, &progress);
    result = (int)signature_result_to_jni(core_result, &progress);
    if (result == PROGRESS_JNI_SUCCESS) {
        values[0] = (jint)verified.format_version;
        values[1] = (jint)verified.signature_status;
        values[2] = verified.signature_status == NEKOKEM_SIGNATURE_TRUSTED
                        ? (jint)verified.trusted_signer_index : -1;
        values[3] = (jint)written.format_version;
        (*env)->SetIntArrayRegion(env, report, 0, 4, values);
        if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
            result = PROGRESS_JNI_JAVA_EXCEPTION;
            goto cleanup;
        }
        if (verified.format_version == 5) {
            jstring fingerprint =
                (*env)->NewStringUTF(env, verified.signer_fingerprint);

            if (fingerprint == NULL) {
                result = (*env)->ExceptionCheck(env) == JNI_TRUE
                             ? PROGRESS_JNI_JAVA_EXCEPTION
                             : PROGRESS_JNI_ALLOCATION_ERROR;
                goto cleanup;
            }
            (*env)->SetObjectArrayElement(env, signer, 0, fingerprint);
            (*env)->DeleteLocalRef(env, fingerprint);
            if ((*env)->ExceptionCheck(env) == JNI_TRUE) {
                result = PROGRESS_JNI_JAVA_EXCEPTION;
            }
        }
    }

cleanup:
    OPENSSL_clear_free(password, password_len);
    OPENSSL_cleanse(&verified, sizeof(verified));
    progress_path_release(env, &work);
    progress_path_release(env, &private_path);
    progress_path_release(env, &output);
    progress_path_release(env, &input);
    progress_paths_release(env, keys, acquired);
    if (trusted_values != NULL) {
        progress_path_copies_release(trusted_values, trusted_count);
    }
    free(trusted_values);
    return (jint)result;
}
