#include "cli.h"
#include "i18n.h"

#include "file.h"
#include "nekokem.h"
#include "secure_mem.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <pwd.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif
#include "terminal.h"

#define PUBLIC_KEY_PATH "keys/public.key"
#define PRIVATE_KEY_PATH "keys/private.key"
#define PROTECTED_PRIVATE_KEY_PATH "keys/private.key.enc"
#define MAX_PASSWORD_SIZE 1024U
#define MAX_PASTED_KEY_SIZE (1024U * 1024U)
#define MAX_PROMPT_LINE_SIZE 4096U
#define MAX_PASTED_KEY_LINE_SIZE 16384U

typedef struct {
    unsigned char *data;
    size_t length;
    size_t capacity;
} PasswordBuffer;

/*
 * An interrupted run must not leave echo off, a pasted key or a partial
 * output behind. The pasted key's names live in fixed buffers, so the
 * handlers below can remove them without allocating.
 */
#ifdef _WIN32
/*
 * The console handler runs on another thread; this lock orders it with the
 * main thread, and the handler keeps it, since the process is ending.
 */
static SRWLOCK cli_paste_lock = SRWLOCK_INIT;
static char cli_paste_file[4096];
static char cli_paste_directory[4096];
static int cli_paste_active;
/* While the paste stream writes the file, nothing can open it to delete it;
 * a DELETE-only duplicate of that handle can mark it for deletion instead. */
static HANDLE cli_paste_handle;

static void cli_paste_track(const char *file, const char *directory, FILE *stream)
{
    HANDLE handle = NULL;

    if (strlen(file) >= sizeof(cli_paste_file) ||
        strlen(directory) >= sizeof(cli_paste_directory)) {
        return;
    }
    if (!DuplicateHandle(GetCurrentProcess(), (HANDLE)_get_osfhandle(_fileno(stream)),
                         GetCurrentProcess(), &handle, DELETE, FALSE, 0)) {
        handle = NULL;
    }
    AcquireSRWLockExclusive(&cli_paste_lock);
    memcpy(cli_paste_file, file, strlen(file) + 1U);
    memcpy(cli_paste_directory, directory, strlen(directory) + 1U);
    cli_paste_handle = handle;
    cli_paste_active = 1;
    ReleaseSRWLockExclusive(&cli_paste_lock);
}

/* Once the paste stream is closed; deletion by name works from then on. */
static void cli_paste_release_handle(void)
{
    AcquireSRWLockExclusive(&cli_paste_lock);
    if (cli_paste_handle != NULL) {
        CloseHandle(cli_paste_handle);
        cli_paste_handle = NULL;
    }
    ReleaseSRWLockExclusive(&cli_paste_lock);
}

static void cli_paste_untrack(void)
{
    cli_paste_release_handle();
    AcquireSRWLockExclusive(&cli_paste_lock);
    cli_paste_active = 0;
    ReleaseSRWLockExclusive(&cli_paste_lock);
}

/*
 * Ctrl+C, Ctrl+Break and a closed console run this on another thread, then
 * the process exits. Core's partial outputs are delete-pending until their
 * commit, so Windows removes them with the process; Core first lets a
 * publication in progress finish and blocks any later one.
 */
static BOOL WINAPI cli_console_interrupted(DWORD event)
{
    (void)event;
    if (InterlockedCompareExchange(&cli_echo_hidden, 0, 0) != 0) {
        (void)SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), cli_visible_mode);
    }
    AcquireSRWLockExclusive(&cli_paste_lock);
    if (cli_paste_active != 0) {
        FILE_DISPOSITION_INFO disposition = {TRUE};

        if (cli_paste_handle != NULL) {
            /* Removed when the process's handles close. */
            (void)SetFileInformationByHandle(cli_paste_handle, FileDispositionInfo,
                                             &disposition, sizeof(disposition));
        } else {
            (void)windows_delete_regular(cli_paste_file);
            (void)windows_remove_directory(cli_paste_directory);
        }
    }
    file_remove_temporary_outputs();
    return FALSE;
}

void cli_install_interrupt_handlers(void)
{
    (void)SetConsoleCtrlHandler(cli_console_interrupted, TRUE);
}
#else
static char cli_paste_file[4096];
static char cli_paste_directory[4096];
static volatile sig_atomic_t cli_paste_active;

static void cli_paste_release_handle(void)
{
}

static void cli_paste_track(const char *file, const char *directory)
{
    if (strlen(file) < sizeof(cli_paste_file) &&
        strlen(directory) < sizeof(cli_paste_directory)) {
        memcpy(cli_paste_file, file, strlen(file) + 1U);
        memcpy(cli_paste_directory, directory, strlen(directory) + 1U);
        atomic_signal_fence(memory_order_seq_cst);
        cli_paste_active = 1;
    }
}

static void cli_paste_untrack(void)
{
    cli_paste_active = 0;
}

/* SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM: clean up, then die of it. */
static void cli_signal_terminate(int signal_number)
{
    if (cli_echo_hidden != 0) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &cli_visible_terminal);
    }
    if (cli_paste_active != 0) {
        (void)unlink(cli_paste_file);
        (void)rmdir(cli_paste_directory);
    }
    file_remove_temporary_outputs();
    (void)signal(signal_number, SIG_DFL);
    /* Blocked until this handler returns, then fatal with its usual status. */
    (void)raise(signal_number);
}

/* Ctrl+Z: show input again while stopped; SIGCONT hides it again. */
static void cli_signal_stop(int signal_number)
{
    int saved_errno = errno;
    struct sigaction action;
    sigset_t unblocked;

    if (cli_echo_hidden != 0) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &cli_visible_terminal);
    }
    (void)sigaction(signal_number, NULL, &action);
    (void)signal(signal_number, SIG_DFL);
    (void)sigemptyset(&unblocked);
    (void)sigaddset(&unblocked, signal_number);
    (void)sigprocmask(SIG_UNBLOCK, &unblocked, NULL);
    (void)raise(signal_number);
    (void)sigaction(signal_number, &action, NULL);
    errno = saved_errno;
}

static void cli_signal_continue(int signal_number)
{
    int saved_errno = errno;

    (void)signal_number;
    if (cli_echo_hidden != 0) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &cli_hidden_terminal);
    }
    errno = saved_errno;
}

static void cli_install_signal(int signal_number, void (*handler)(int),
                               const sigset_t *mask, int flags)
{
    struct sigaction action;
    struct sigaction previous;

    /* Keep a signal ignored at start ignored, as nohup and shells expect. */
    if (sigaction(signal_number, NULL, &previous) != 0 ||
        previous.sa_handler == SIG_IGN) {
        return;
    }
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    action.sa_mask = *mask;
    action.sa_flags = flags;
    (void)sigaction(signal_number, &action, NULL);
}

void cli_install_interrupt_handlers(void)
{
    static const int terminating[] = {SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM};
    sigset_t mask;
    size_t index;

    (void)sigemptyset(&mask);
    for (index = 0U; index < sizeof(terminating) / sizeof(terminating[0]); ++index) {
        (void)sigaddset(&mask, terminating[index]);
    }
    cli_install_signal(SIGTSTP, cli_signal_stop, &mask, SA_RESTART);
    cli_install_signal(SIGCONT, cli_signal_continue, &mask, SA_RESTART);
    (void)sigaddset(&mask, SIGTSTP);
    (void)sigaddset(&mask, SIGCONT);
    for (index = 0U; index < sizeof(terminating) / sizeof(terminating[0]); ++index) {
        cli_install_signal(terminating[index], cli_signal_terminate, &mask, 0);
    }
}
#endif

int cli_disable_core_dumps(void)
{
#ifndef _WIN32
    const struct rlimit limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &limit) != 0) {
        print_system_error("Cannot disable core dumps");
        return 0;
    }
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        print_system_error("Cannot disable process dumpability");
        return 0;
    }
#endif
#endif
    return 1;
}

/* Reject malformed UTF-8 for newly created passwords without changing the
 * byte interpretation of passwords used to unlock an existing private key. */
static int password_is_utf8(const unsigned char *data, size_t length)
{
    size_t index = 0U;
    while (index < length) {
        unsigned int first = data[index++];
        unsigned int scalar;
        unsigned int minimum;
        size_t continuation;
        if (first < 0x80U) continue;
        if (first >= 0xc2U && first <= 0xdfU) {
            scalar = first & 0x1fU; minimum = 0x80U; continuation = 1U;
        } else if (first >= 0xe0U && first <= 0xefU) {
            scalar = first & 0x0fU; minimum = 0x800U; continuation = 2U;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            scalar = first & 0x07U; minimum = 0x10000U; continuation = 3U;
        } else return 0;
        if (continuation > length - index) return 0;
        while (continuation-- > 0U) {
            unsigned int next = data[index++];
            if ((next & 0xc0U) != 0x80U) return 0;
            scalar = (scalar << 6U) | (next & 0x3fU);
        }
        if (scalar < minimum || scalar > 0x10ffffU ||
            (scalar >= 0xd800U && scalar <= 0xdfffU)) return 0;
    }
    return 1;
}

#ifndef _WIN32
/* The desktop bridge's staging policy: owned, 0700 and no extended ACL grant. */
static int private_temp_parent(const char *path)
{
    struct stat status;
    int directory;
    int safe;

    if (path == NULL || path[0] != '/') return 0;
    directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) return 0;
    safe = fstat(directory, &status) == 0 && S_ISDIR(status.st_mode) &&
           status.st_uid == geteuid() &&
           (status.st_mode & (mode_t)0777) == (mode_t)0700 &&
           file_private_acl_is_safe(directory);
    (void)close(directory);
    return safe;
}

static char *create_paste_directory(void)
{
    const char *parent = getenv("XDG_RUNTIME_DIR");
    char *fallback = NULL;
    char *directory = NULL;
    size_t capacity;
#ifdef __APPLE__
    char darwin[4096];
#endif
    if (!private_temp_parent(parent)) {
        parent = NULL;
#ifdef __APPLE__
        /* The per-user temporary directory: private, cleaned by the system
         * and left out of Time Machine, unlike a folder in the home. */
        capacity = confstr(_CS_DARWIN_USER_TEMP_DIR, darwin, sizeof(darwin));
        if (capacity > 1U && capacity <= sizeof(darwin)) {
            if (darwin[capacity - 2U] == '/') darwin[capacity - 2U] = '\0';
            if (private_temp_parent(darwin)) parent = darwin;
        }
#endif
    }
    if (parent == NULL) {
        const char *home = getenv("HOME");
        struct stat status;
        if (home == NULL || home[0] != '/') {
            struct passwd *user = getpwuid(geteuid());
            home = user == NULL ? NULL : user->pw_dir;
        }
        if (home == NULL || home[0] != '/' || lstat(home, &status) != 0 ||
            !S_ISDIR(status.st_mode) || status.st_uid != geteuid()) {
            errno = EACCES;
            goto cleanup;
        }
        capacity = strlen(home) + sizeof("/.nekokem-tmp");
        fallback = malloc(capacity);
        if (fallback == NULL) goto cleanup;
        (void)snprintf(fallback, capacity, "%s/.nekokem-tmp", home);
        if (!ensure_directory(fallback, 0700)) goto cleanup;
        parent = fallback;
    }
    capacity = strlen(parent) + sizeof("/nekokem-paste.XXXXXX");
    /* The signal-cleanup buffers must retain every accepted temporary name. */
    if (capacity + sizeof("/key.pem") > sizeof(cli_paste_file)) {
        errno = ENAMETOOLONG;
        goto cleanup;
    }
    directory = malloc(capacity);
    if (directory == NULL) goto cleanup;
    (void)snprintf(directory, capacity, "%s/nekokem-paste.XXXXXX", parent);
    if (mkdtemp(directory) == NULL) {
        free(directory);
        directory = NULL;
    } else if (!private_temp_parent(directory)) {
        /* An inherited ACL entry would expose the pasted key file. */
        (void)rmdir(directory);
        free(directory);
        directory = NULL;
        errno = EACCES;
    }
cleanup:
    free(fallback);
    return directory;
}
#endif

static void print_usage(FILE *output, const char *program)
{
    const char *safe_program = file_display_safe_path(program);
    fprintf(output,
            file_message("Usage:\n"
            "  %s\n"
            "  %s --version\n"
            "  %s keygen\n"
            "  %s keygen hybrid\n"
            "  %s keygen --replace\n"
            "  %s encrypt hybrid [--sign-key <private.key.enc>] "
            "[--legacy-private-key] [--unsigned] "
            "<input_file> <output_file> <public.key> [<public.key> ...]\n"
            "  %s decrypt hybrid [--trust <public.key>]... "
            "[--require-signature] [--require-trusted] "
            "[--save-signer <signer.key>] [--legacy-private-key] "
            "<input_file> <output_file> <private.key|private.key.enc>\n"
            "  %s reencrypt hybrid [--key <private.key.enc>] "
            "[--legacy-private-key] [--unsigned] [--drop-name] "
            "[--trust <public.key>]... [--require-signature] "
            "[--require-trusted] "
            "<input_file> <output_file> <public.key> [<public.key> ...]\n"
            "  %s upgrade-key [[--legacy-private-key] <public.key> <private.key.enc>]\n"
            "  %s change-password [[--legacy-private-key] <public.key> <private.key.enc>]\n"
            "  %s export-legacy-public-key <public.key> <output.key>\n"
            "  %s export-legacy-private-key <output.enc>\n"
            "  %s fingerprint <public.key>\n"
            "Encryption signs with keys/private.key.enc unless --sign-key or "
            "--unsigned is given.\n"
            "Re-encryption opens the file with keys/private.key.enc (or --key) "
            "and encrypts it again for the listed keys; the output may be the "
            "input file.\n"
            "A private key in the NKPR v1 or v2 format opens only at "
            "keys/private.key.enc or with --legacy-private-key.\n"),
            safe_program, safe_program, safe_program, safe_program,
            safe_program, safe_program, safe_program, safe_program,
            safe_program, safe_program, safe_program, safe_program,
            safe_program);
    fputs(file_message(
        "  --help                 Show this help\n"
        "  --lang LANGUAGE        Override language for this command\n"
        "  --set-lang LANGUAGE    Save language (system, en, zh-CN, zh-TW, ja, ko)\n"
        "Language: --lang > saved preference > LC_ALL > LC_MESSAGES > LANG > en\n"
        "Use --lang system or --set-lang system to follow the system.\n"), output);
}

void cli_print_usage(const char *program)
{
    print_usage(stderr, program);
}

void cli_print_help(const char *program)
{
    print_usage(stdout, program);
}

static void password_buffer_cleanup(PasswordBuffer *password)
{
    if (password == NULL) {
        return;
    }
    secure_free(password->data, password->capacity);
    password->data = NULL;
    password->length = 0U;
    password->capacity = 0U;
}

static int read_password_line(const char *prompt,
                              PasswordBuffer *password)
{
    CliTerminal original_terminal;
    unsigned char *buffer = NULL;
    size_t length = 0U;
    /* CRLF input (Windows binary stdin, or a CRLF stream redirected on any
     * platform) keeps a trailing CR; reserve it without reducing the
     * 1024-byte password limit or treating Ctrl-Z as EOF. */
    const size_t capacity = MAX_PASSWORD_SIZE + 2U;
    int character = EOF;
    int echo_disabled = 0;
    int too_long = 0;
    int success = 0;

    password_buffer_cleanup(password);
    buffer = OPENSSL_zalloc(capacity);
    if (buffer == NULL) {
        print_openssl_error("Cannot allocate password buffer");
        goto cleanup;
    }
    if (cli_terminal_is_echoing_pty()) {
        fputs(file_message("Cannot hide secret input in an MSYS or mintty terminal; use Windows Terminal or redirected stdin\n"), stderr);
        goto cleanup;
    }
    if (!cli_terminal_hide(&original_terminal, &echo_disabled)) {
        print_system_error("Cannot disable password echo");
        goto cleanup;
    }
    if (fputs(prompt, stdout) == EOF || fflush(stdout) != 0) {
        print_system_error("Cannot display password prompt");
        goto cleanup;
    }

    for (;;) {
        character = cli_input_getc();
        if (character == EOF || character == '\n') {
            break;
        }
        if (length <= MAX_PASSWORD_SIZE) {
            buffer[length++] = (unsigned char)character;
        } else {
            too_long = 1;
        }
    }
    if (length > 0U && buffer[length - 1U] == '\r') {
        --length;
        buffer[length] = '\0';
    }
    if (length > MAX_PASSWORD_SIZE) too_long = 1;
    if (character == EOF && cli_input_error() != 0) {
        print_system_error("Cannot read password");
        goto cleanup;
    }
    if (too_long != 0) {
        fprintf(stderr, file_message("Password exceeds %u bytes\n"),
                MAX_PASSWORD_SIZE);
        goto cleanup;
    }
    if (length == 0U) {
        fprintf(stderr, file_message("Password must not be empty\n"));
        goto cleanup;
    }

    password->data = buffer;
    password->length = length;
    password->capacity = capacity;
    buffer = NULL;
    success = 1;

cleanup:
    if (echo_disabled != 0) {
        if (!cli_terminal_restore(&original_terminal, 0)) {
            print_system_error("Cannot restore terminal echo");
            success = 0;
        }
        if (fputc('\n', stdout) == EOF || fflush(stdout) != 0) {
            print_system_error("Cannot update terminal output");
            success = 0;
        }
    }
    secure_free(buffer, capacity);
    if (success == 0) {
        password_buffer_cleanup(password);
    }
    return success;
}

static int prompt_new_private_key_password(PasswordBuffer *password)
{
    PasswordBuffer confirmation = {0};
    int success = 0;

    if (!read_password_line(file_message("请输入私钥保护密码："), password) ||
        !read_password_line(file_message("请再次输入私钥保护密码："),
                            &confirmation)) {
        goto cleanup;
    }
    if (password->length != confirmation.length ||
        CRYPTO_memcmp(password->data, confirmation.data,
                      password->length) != 0) {
        fprintf(stderr, file_message("两次输入的密码不一致\n"));
        goto cleanup;
    }
    if (!password_is_utf8(password->data, password->length)) {
        fputs(file_message("New private-key passwords must be valid UTF-8\n"), stderr);
        goto cleanup;
    }
    success = 1;

cleanup:
    password_buffer_cleanup(&confirmation);
    if (success == 0) {
        password_buffer_cleanup(password);
    }
    return success;
}

/*
 * keygen never replaces keys; --replace rotates them deliberately. Both are
 * decided before asking for a password, so nothing is lost by refusing.
 */
static int generate_hybrid_keypair(int interactive, int replace)
{
    PasswordBuffer password = {0};
    int public_exists = 0;
    int private_exists = 0;
    int success = 0;

    if (!ensure_directory("keys", 0700)) {
        goto cleanup;
    }
    if (!file_path_exists(PUBLIC_KEY_PATH, &public_exists) ||
        !file_path_exists(PROTECTED_PRIVATE_KEY_PATH, &private_exists)) {
        print_system_error("Cannot check the key file path");
        goto cleanup;
    }
    if ((public_exists != 0 || private_exists != 0) && replace == 0) {
        fprintf(stderr,
                file_message("Key files already exist: %s, %s\n"
                             "keygen never replaces existing keys. Back up both "
                             "files; to replace them deliberately, run keygen "
                             "--replace.\n"),
                PUBLIC_KEY_PATH, PROTECTED_PRIVATE_KEY_PATH);
        goto cleanup;
    }
    if (public_exists != 0 || private_exists != 0) {
        fprintf(stderr,
                file_message("Replacing the existing key pair %s and %s. Files "
                             "encrypted for the old public key can only be "
                             "decrypted with the old private key; press Ctrl+C "
                             "now if it is not backed up.\n"),
                PUBLIC_KEY_PATH, PROTECTED_PRIVATE_KEY_PATH);
    }
    if (!prompt_new_private_key_password(&password)) {
        goto cleanup;
    }
    if (!(replace != 0 ? nekokem_replace_keypair
                       : nekokem_generate_keypair)(
            PUBLIC_KEY_PATH, PROTECTED_PRIVATE_KEY_PATH,
            password.data, password.length)) {
        goto cleanup;
    }
    password_buffer_cleanup(&password);
    if (interactive != 0) {
        printf(file_message("已生成：\n  %s\n  %s\n"),
               PUBLIC_KEY_PATH, PROTECTED_PRIVATE_KEY_PATH);
    } else {
        printf(file_message("Generated identity keys (X448 + ML-KEM-1024 encryption, Ed448 + ML-DSA-87 signing): %s and %s\n"),
               PUBLIC_KEY_PATH, PROTECTED_PRIVATE_KEY_PATH);
    }
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

int cli_run_hybrid_keygen(int replace)
{
    return generate_hybrid_keypair(0, replace);
}

/*
 * keys/private.key.enc is the installation's own key. Any other private-key
 * file may have been written by someone else, so an NKPR v1 or v2 file there
 * is opened only with --legacy-private-key; see docs/key-commitment.md.
 */
static int private_key_is_own(const char *private_key_path)
{
    int same = 0;

    return strcmp(private_key_path, PROTECTED_PRIVATE_KEY_PATH) == 0 ||
           (file_paths_are_same_file(private_key_path,
                                     PROTECTED_PRIVATE_KEY_PATH, &same) &&
            same != 0);
}

/*
 * Decides before the password prompt whether an older-format key may be
 * unlocked: *accept is passed to Core, *legacy says it is NKPR v1 or v2.
 */
static int legacy_key_allowed(const char *private_key_path, int legacy_option,
                              int *accept, int *legacy)
{
    *legacy = nekokem_private_key_is_legacy(private_key_path) == 1;
    *accept = legacy_option != 0 || private_key_is_own(private_key_path);
    if (*legacy && !*accept) {
        fputs(file_message("This private key uses an older format that is accepted only as your own key\n"), stderr);
        fputs(file_message("Pass --legacy-private-key only for a key you exported yourself from an older NekoKEM.\n"), stderr);
        return 0;
    }
    return 1;
}

static void suggest_key_update(const char *private_key_path, int legacy)
{
    if (legacy && private_key_is_own(private_key_path)) {
        fputs(file_message("Your private key uses an older format. Run upgrade-key to rewrite it as NKPR v3.\n"),
              stderr);
    }
}

static int read_existing_password(const char *private_key_path,
                                  PasswordBuffer *password)
{
    return nekokem_private_key_requires_password(private_key_path) == 0 ||
           read_password_line(file_message("请输入私钥密码："), password);
}

/* The input's last path component, recorded so decryption can show it. */
static const char *original_name_of(const char *input_path)
{
    const char *name = input_path;
    const char *cursor;

    for (cursor = input_path; *cursor != '\0'; ++cursor) {
#ifdef _WIN32
        if (*cursor == '/' || *cursor == '\\' || *cursor == ':') {
#else
        if (*cursor == '/') {
#endif
            name = cursor + 1;
        }
    }
    return nekokem_original_name_is_valid(name) ? name : NULL;
}

int cli_run_hybrid_encrypt(const char *input_path,
                           const char *output_path,
                           const char *const *public_key_paths,
                           size_t public_key_count,
                           const char *sign_key_path,
                           int unsigned_output,
                           int legacy_key)
{
    PasswordBuffer password = {0};
    NekoKEMEncryptOptions options;
    NekoKEMEncryptResult result;
    int accept_legacy = 0;
    int legacy = 0;
    int success = 0;

    memset(&options, 0, sizeof(options));
    memset(&result, 0, sizeof(result));
    options.struct_size = sizeof(options);
    result.struct_size = sizeof(result);
    options.original_name = original_name_of(input_path);
    if (unsigned_output != 0) {
        options.flags = NEKOKEM_ENCRYPT_UNSIGNED;
    } else {
        int exists = 0;

        if (sign_key_path == NULL) {
            sign_key_path = PROTECTED_PRIVATE_KEY_PATH;
        }
        if (!file_path_exists(sign_key_path, &exists)) {
            print_system_error("Cannot check the key file path");
            goto cleanup;
        }
        if (exists == 0) {
            fprintf(stderr, file_message("Signing key not found: %s\nEncryption signs with your identity key; run keygen, pass --sign-key, or pass --unsigned for a file recipients cannot attribute to you.\n"),
                    file_display_safe_path(sign_key_path));
            goto cleanup;
        }
        if (!legacy_key_allowed(sign_key_path, legacy_key, &accept_legacy,
                                &legacy) ||
            !read_existing_password(sign_key_path, &password)) {
            goto cleanup;
        }
        if (accept_legacy) {
            options.flags = NEKOKEM_ENCRYPT_LEGACY_SENDER_KEY;
        }
        options.sender_private_key_path = sign_key_path;
        options.password = password.data;
        options.password_len = password.length;
    }
    if (nekokem_encrypt_file_v5_with_progress(
            input_path, output_path, public_key_paths, public_key_count,
            &options, &result, NULL, NULL) != NEKOKEM_OPERATION_SUCCESS) {
        goto cleanup;
    }
    password_buffer_cleanup(&password);
    if (result.format_version == 5) {
        printf(file_message("Encrypted and signed NKEM v5 for %zu recipient(s) %s -> %s\n"),
               public_key_count, file_display_safe_path(input_path),
               file_display_safe_path(output_path));
    } else {
        if (result.format_version == 3) {
            printf(file_message("Encrypted hybrid NKEM v3 %s -> %s\n"),
                   file_display_safe_path(input_path),
                   file_display_safe_path(output_path));
        } else {
            printf(file_message("Encrypted NKEM v4 for %zu recipients %s -> %s\n"),
                   public_key_count, file_display_safe_path(input_path),
                   file_display_safe_path(output_path));
        }
        fputs(file_message("Warning: this file is not signed; recipients cannot confirm that it came from you.\n"),
              stderr);
    }
    if (unsigned_output == 0) {
        suggest_key_update(sign_key_path, legacy);
    }
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

static void print_signature_status(const NekoKEMVerifyResult *result,
                                   const char *const *trusted_paths)
{
    if (result->signature_status == NEKOKEM_SIGNATURE_TRUSTED) {
        printf(file_message("Signature: valid, signed by trusted key %s\nSigner fingerprint:\n%s\n"),
               file_display_safe_path(
                   trusted_paths[result->trusted_signer_index]),
               result->signer_fingerprint);
    } else if (result->signature_status ==
               NEKOKEM_SIGNATURE_VALID_UNTRUSTED) {
        printf(file_message("Signature: valid, but the signer is not one of your trusted keys; compare this fingerprint with the sender:\n%s\n"),
               result->signer_fingerprint);
    } else {
        printf(file_message("Signature: none. This NKEM v%d file is not signed, so its sender cannot be confirmed.\n"),
               result->format_version);
    }
}

int cli_run_hybrid_decrypt(const char *input_path,
                           const char *output_path,
                           const char *private_key_path,
                           const CliVerifyOptions *verify)
{
    static const CliVerifyOptions none = {NULL, 0U, 0, 0, NULL, 0};
    PasswordBuffer password = {0};
    NekoKEMVerifyPolicy policy;
    NekoKEMVerifyResult result;
    int accept_legacy = 0;
    int legacy = 0;
    int status;
    int success = 0;

    if (verify == NULL) {
        verify = &none;
    }
    memset(&policy, 0, sizeof(policy));
    memset(&result, 0, sizeof(result));
    policy.struct_size = sizeof(policy);
    result.struct_size = sizeof(result);
    policy.flags = (verify->require_signature != 0
                        ? NEKOKEM_VERIFY_REQUIRE_SIGNATURE
                        : 0U) |
                   (verify->require_trusted != 0
                        ? NEKOKEM_VERIFY_REQUIRE_TRUSTED
                        : 0U);
    policy.trusted_signer_paths = verify->trusted_paths;
    policy.trusted_signer_count = verify->trusted_count;
    policy.signer_public_key_output_path = verify->save_signer_path;
    if (!legacy_key_allowed(private_key_path, verify->legacy_private_key,
                            &accept_legacy, &legacy) ||
        !read_existing_password(private_key_path, &password)) {
        goto cleanup;
    }
    if (accept_legacy) {
        policy.flags |= NEKOKEM_VERIFY_LEGACY_PRIVATE_KEY;
    }
    status = nekokem_decrypt_file_verified_with_progress(
        input_path, output_path, private_key_path, password.data,
        password.length, &policy, &result, NULL, NULL);
    password_buffer_cleanup(&password);
    if (status != NEKOKEM_OPERATION_SUCCESS) {
        goto cleanup;
    }
    printf(file_message("Decrypted NKEM %s -> %s\n"),
           file_display_safe_path(input_path), file_display_safe_path(output_path));
    print_signature_status(&result, verify->trusted_paths);
    if (result.original_name[0] != '\0') {
        printf(file_message("Original file name: %s\n"), result.original_name);
    }
    if (verify->save_signer_path != NULL) {
        printf(file_message("Saved the signer's public key: %s\n"),
               file_display_safe_path(verify->save_signer_path));
    }
    suggest_key_update(private_key_path, legacy);
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

int cli_run_hybrid_reencrypt(const char *input_path,
                             const char *output_path,
                             const char *const *public_key_paths,
                             size_t public_key_count,
                             const char *private_key_path,
                             const CliReencryptOptions *reencrypt)
{
    PasswordBuffer password = {0};
    NekoKEMVerifyPolicy policy;
    NekoKEMReencryptOptions options;
    NekoKEMVerifyResult verified;
    NekoKEMEncryptResult written;
    int accept_legacy = 0;
    int legacy = 0;
    int exists = 0;
    int status;
    int success = 0;

    memset(&policy, 0, sizeof(policy));
    memset(&options, 0, sizeof(options));
    memset(&verified, 0, sizeof(verified));
    memset(&written, 0, sizeof(written));
    policy.struct_size = sizeof(policy);
    options.struct_size = sizeof(options);
    verified.struct_size = sizeof(verified);
    written.struct_size = sizeof(written);
    policy.flags = (reencrypt->require_signature != 0
                        ? NEKOKEM_VERIFY_REQUIRE_SIGNATURE
                        : 0U) |
                   (reencrypt->require_trusted != 0
                        ? NEKOKEM_VERIFY_REQUIRE_TRUSTED
                        : 0U);
    policy.trusted_signer_paths = reencrypt->trusted_paths;
    policy.trusted_signer_count = reencrypt->trusted_count;
    if (private_key_path == NULL) {
        private_key_path = PROTECTED_PRIVATE_KEY_PATH;
    }
    if (!file_path_exists(private_key_path, &exists)) {
        print_system_error("Cannot check the key file path");
        goto cleanup;
    }
    if (exists == 0) {
        fprintf(stderr, file_message("Private key not found: %s\n"),
                file_display_safe_path(private_key_path));
        goto cleanup;
    }
    if (!legacy_key_allowed(private_key_path, reencrypt->legacy_private_key,
                            &accept_legacy, &legacy) ||
        !read_existing_password(private_key_path, &password)) {
        goto cleanup;
    }
    options.flags = (reencrypt->unsigned_output != 0
                         ? NEKOKEM_REENCRYPT_UNSIGNED
                         : 0U) |
                    (accept_legacy ? NEKOKEM_REENCRYPT_LEGACY_PRIVATE_KEY
                                   : 0U) |
                    (reencrypt->drop_name != 0 ? NEKOKEM_REENCRYPT_DROP_NAME
                                               : 0U);
    options.private_key_path = private_key_path;
    options.password = password.data;
    options.password_len = password.length;
    options.policy = &policy;
    status = nekokem_reencrypt_file_with_progress(
        input_path, output_path, public_key_paths, public_key_count, &options,
        &verified, &written, NULL, NULL);
    password_buffer_cleanup(&password);
    if (status != NEKOKEM_OPERATION_SUCCESS) {
        goto cleanup;
    }
    printf(file_message("Re-encrypted NKEM v%d as NKEM v%d for %zu recipient(s) %s -> %s\n"),
           verified.format_version, written.format_version, public_key_count,
           file_display_safe_path(input_path),
           file_display_safe_path(output_path));
    print_signature_status(&verified, reencrypt->trusted_paths);
    if (written.format_version != 5) {
        fputs(file_message("Warning: this file is not signed; recipients cannot confirm that it came from you.\n"),
              stderr);
    }
    suggest_key_update(private_key_path, legacy);
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

static int print_fingerprint(const char *public_key_path)
{
    char fingerprint[NEKOKEM_FINGERPRINT_STRING_SIZE];
    int success = 0;

    if (!nekokem_public_key_fingerprint(public_key_path, fingerprint,
                                        sizeof(fingerprint))) {
        goto cleanup;
    }
    printf(file_message("Fingerprint:\n%s\n"), fingerprint);
    if (nekokem_public_key_can_verify(public_key_path) != 1) {
        fputs(file_message("This legacy key can receive files but cannot sign; upgrade it with upgrade-key.\n"),
              stdout);
    }
    success = 1;

cleanup:
    secure_mem_clear(fingerprint, sizeof(fingerprint));
    return success;
}

/*
 * Brings the user's own key pair up to date: an NKPR v1 key gains signing
 * keys and an NKPR v2 key keeps its keys; both are rewritten as NKPR v3 with
 * the same password. Unlocking an older format at any path but the own key
 * needs --legacy-private-key, as for decryption: the file might have been
 * written by someone else to open under several passwords.
 */
int cli_run_upgrade_key(const char *public_key_path,
                        const char *private_key_path,
                        int legacy_key)
{
    PasswordBuffer password = {0};
    int accept_legacy = 0;
    int legacy = 0;
    int identity;
    int success = 0;

    if (public_key_path == NULL) {
        public_key_path = PUBLIC_KEY_PATH;
        private_key_path = PROTECTED_PRIVATE_KEY_PATH;
    }
    if (!legacy_key_allowed(private_key_path, legacy_key, &accept_legacy,
                            &legacy)) {
        goto cleanup;
    }
    identity = nekokem_public_key_can_verify(public_key_path) == 1;
    if (identity && nekokem_private_key_exists(private_key_path) == 1 &&
        nekokem_private_key_is_legacy(private_key_path) == 0) {
        printf(file_message("The key pair is already in the current format\n"));
        success = 1;
        goto cleanup;
    }
    /* Core checks the older format again on the bytes it decrypts, so a
     * file replaced during the prompt is refused as well. */
    if (!read_password_line(file_message("请输入私钥密码："), &password) ||
        nekokem_update_private_key_format(
            public_key_path, private_key_path, password.data,
            password.length,
            accept_legacy ? NEKOKEM_PRIVATE_KEY_LEGACY : 0U) != 1) {
        goto cleanup;
    }
    password_buffer_cleanup(&password);
    if (identity) {
        printf(file_message("Rewrote %s as NKPR v3; the keys and password are unchanged\n"),
               file_display_safe_path(private_key_path));
        success = 1;
        goto cleanup;
    }
    printf(file_message("Added Ed448 + ML-DSA-87 signing keys to %s and %s\n"),
           file_display_safe_path(public_key_path),
           file_display_safe_path(private_key_path));
    if (!print_fingerprint(public_key_path)) {
        goto cleanup;
    }
    fputs(file_message("Send the new public key to your contacts. NekoKEM 4.x cannot read it; give those users export-legacy-public-key output instead.\n"),
          stdout);
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

/*
 * Changes the password of the user's own key pair; the keys stay the same.
 * The legacy rule is the same as for upgrade-key, and the new password is
 * asked twice. A NekoKEM 4.x key is upgraded with upgrade-key first.
 */
int cli_run_change_password(const char *public_key_path,
                            const char *private_key_path,
                            int legacy_key)
{
    PasswordBuffer password = {0};
    PasswordBuffer new_password = {0};
    int accept_legacy = 0;
    int legacy = 0;
    int success = 0;

    if (public_key_path == NULL) {
        public_key_path = PUBLIC_KEY_PATH;
        private_key_path = PROTECTED_PRIVATE_KEY_PATH;
    }
    if (!legacy_key_allowed(private_key_path, legacy_key, &accept_legacy,
                            &legacy)) {
        goto cleanup;
    }
    if (nekokem_private_key_exists(private_key_path) != 1) {
        fputs(file_message("Only a protected NKPR private key can change its password\n"),
              stderr);
        goto cleanup;
    }
    if (nekokem_public_key_can_verify(public_key_path) != 1) {
        fputs(file_message("Upgrade this key with upgrade-key before changing its password.\n"),
              stderr);
        goto cleanup;
    }
    if (!read_password_line(file_message("请输入当前私钥密码："), &password) ||
        nekokem_check_private_key_password_flags(
            private_key_path, password.data, password.length,
            accept_legacy ? NEKOKEM_PRIVATE_KEY_LEGACY : 0U) != 1) {
        goto cleanup;
    }
    /* Core opens the key again with the old password before writing. */
    if (!prompt_new_private_key_password(&new_password) ||
        nekokem_change_private_key_password(
            public_key_path, private_key_path, password.data,
            password.length, new_password.data, new_password.length,
            accept_legacy ? NEKOKEM_PRIVATE_KEY_LEGACY : 0U) != 1) {
        goto cleanup;
    }
    printf(file_message("Changed the password of %s; the keys are unchanged\n"),
           file_display_safe_path(private_key_path));
    success = 1;

cleanup:
    password_buffer_cleanup(&new_password);
    password_buffer_cleanup(&password);
    return success;
}

int cli_run_export_legacy_public_key(const char *public_key_path,
                                     const char *output_path)
{
    if (!nekokem_export_legacy_public_key(public_key_path, output_path)) {
        return 0;
    }
    printf(file_message("Wrote the two-component public key for NekoKEM 4.x: %s\n"),
           file_display_safe_path(output_path));
    return 1;
}

int cli_run_export_legacy_private_key(const char *output_path)
{
    PasswordBuffer password = {0};
    int success = 0;

    if (!read_password_line(file_message("请输入私钥密码："), &password) ||
        nekokem_export_private_key_legacy(PROTECTED_PRIVATE_KEY_PATH,
                                          password.data, password.length,
                                          output_path,
                                          NEKOKEM_PRIVATE_KEY_LEGACY) != 1) {
        goto cleanup;
    }
    printf(file_message("Wrote the private key for NekoKEM 5.2 and earlier: %s\n"),
           file_display_safe_path(output_path));
    success = 1;

cleanup:
    password_buffer_cleanup(&password);
    return success;
}

int cli_run_fingerprint(const char *public_key_path)
{
    return print_fingerprint(public_key_path);
}

/*
 * A pasted two-block legacy key ends at the first line after it that does
 * not start another PEM block; that line is the answer to the next prompt.
 */
static char *cli_pending_line;

static char *read_prompt_line(const char *prompt)
{
    char *line;
    size_t length = 0U;
    int character = EOF;
    int too_long = 0;

    if (fputs(prompt, stdout) == EOF || fflush(stdout) != 0) {
        print_system_error("Cannot display prompt");
        return NULL;
    }
    if (cli_pending_line != NULL) {
        line = cli_pending_line;
        cli_pending_line = NULL;
        if (strlen(line) > MAX_PROMPT_LINE_SIZE) {
            fprintf(stderr, file_message("Input exceeds %u bytes and was discarded\n"),
                    MAX_PROMPT_LINE_SIZE);
            line[0] = '\0';
        }
        return line;
    }
    line = calloc(MAX_PROMPT_LINE_SIZE + 1U, 1U);
    if (line == NULL) {
        print_system_error("Cannot allocate input buffer");
        return NULL;
    }
    for (;;) {
        character = cli_input_getc();
        if (character == EOF || character == '\n') {
            break;
        }
        if (length < MAX_PROMPT_LINE_SIZE) {
            line[length++] = (char)character;
        } else {
            too_long = 1;
        }
    }
    if (character == EOF && cli_input_error() != 0) {
        print_system_error("Cannot read input");
        free(line);
        return NULL;
    }
    if (character == EOF && length == 0U && too_long == 0) {
        free(line);
        return NULL;
    }
    if (too_long != 0) {
        fprintf(stderr, file_message("Input exceeds %u bytes and was discarded\n"),
                MAX_PROMPT_LINE_SIZE);
        line[0] = '\0';
        return line;
    }
    if (length > 0U && line[length - 1U] == '\r') {
        line[--length] = '\0';
    }
    return line;
}

/* At EOF, *line stays NULL and 1 is returned only when eof_ok is set. */
static int read_pasted_key_line(char **line,
                                size_t *line_length,
                                size_t *line_capacity,
                                int eof_ok)
{
    char *buffer = NULL;
    size_t length = 0U;
    const size_t capacity = MAX_PASTED_KEY_LINE_SIZE + 2U;
    int character = EOF;
    int too_long = 0;

    if (line == NULL || line_length == NULL || line_capacity == NULL) {
        errno = EINVAL;
        return 0;
    }
    *line = NULL;
    *line_length = 0U;
    *line_capacity = 0U;
    buffer = OPENSSL_zalloc(capacity);
    if (buffer == NULL) {
        print_openssl_error("Cannot allocate pasted-key line buffer");
        return 0;
    }
    for (;;) {
        character = cli_input_getc();
        if (character == EOF || character == '\n') {
            break;
        }
        if (length < MAX_PASTED_KEY_LINE_SIZE) {
            buffer[length++] = (char)character;
        } else {
            too_long = 1;
        }
    }
    if (character == EOF && cli_input_error() != 0) {
        print_system_error("Cannot read pasted key");
        goto cleanup;
    }
    if (character == EOF && length == 0U && too_long == 0) {
        if (eof_ok != 0) {
            secure_free(buffer, capacity);
            return 1;
        }
        fprintf(stderr, file_message("Pasted key ended before two PEM blocks\n"));
        goto cleanup;
    }
    if (too_long != 0) {
        fprintf(stderr, file_message("Pasted-key line exceeds %u bytes and was discarded\n"),
                MAX_PASTED_KEY_LINE_SIZE);
        goto cleanup;
    }
    if (character == '\n') {
        buffer[length++] = '\n';
    }
    buffer[length] = '\0';
    *line = buffer;
    *line_length = length;
    *line_capacity = capacity;
    return 1;

cleanup:
    secure_free(buffer, capacity);
    return 0;
}

static int collect_pasted_key(int private_key, char **temporary_path)
{
    static const char public_end[] = "-----END PUBLIC KEY-----";
    static const char private_end[] = "-----END PRIVATE KEY-----";
#ifndef _WIN32
    static const char filename[] = "/key.pem";
#endif
    const char *end_marker = private_key != 0 ? private_end : public_end;
    CliTerminal original_terminal;
    FILE *output = NULL;
    char *line = NULL;
    char *path = NULL;
    char *directory = NULL;
    size_t line_capacity = 0U;
    size_t line_length = 0U;
    size_t total_size = 0U;
    unsigned int end_markers = 0U;
    int identity_paste = 0;
    int descriptor = -1;
#ifndef _WIN32
    int path_result;
#endif
    int echo_disabled = 0;
    int success = 0;

    *temporary_path = NULL;
#ifdef _WIN32
    if (!windows_create_private_temp(&path, &output)) goto cleanup;
    directory = strdup(path);
    if (directory == NULL) goto cleanup;
    char *last_separator = strrchr(directory, '/');
    if (last_separator == NULL) goto cleanup;
    *last_separator = '\0';
    cli_paste_track(path, directory, output);
#else
    directory = create_paste_directory();
    if (directory == NULL) {
        print_system_error("Cannot create private temporary directory");
        goto cleanup;
    }
    if (!ensure_directory(directory, 0700)) {
        goto cleanup;
    }
    if (strlen(directory) > SIZE_MAX - sizeof(filename)) {
        fprintf(stderr, file_message("Temporary key path is too long\n"));
        goto cleanup;
    }
    path = malloc(strlen(directory) + sizeof(filename));
    if (path == NULL) {
        print_system_error("Cannot allocate temporary key path");
        goto cleanup;
    }
    path_result = snprintf(path, strlen(directory) + sizeof(filename),
                           "%s%s", directory, filename);
    if (path_result < 0 ||
        (size_t)path_result >= strlen(directory) + sizeof(filename)) {
        fprintf(stderr, file_message("Cannot construct temporary key path\n"));
        goto cleanup;
    }
    cli_paste_track(path, directory);
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL |
                      O_NOFOLLOW | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        print_system_error("Cannot create temporary key file");
        goto cleanup;
    }
    if (fchmod(descriptor, 0600) != 0 ||
        !file_private_acl_is_safe(descriptor)) {
        print_system_error("Cannot protect temporary key file");
        goto cleanup;
    }
    output = fdopen(descriptor, "wb");
    if (output == NULL) {
        print_system_error("Cannot open temporary key stream");
        goto cleanup;
    }
    descriptor = -1;
#endif
    if (!file_disable_buffering(output)) {
        goto cleanup;
    }

    if (private_key != 0) {
        if (fputs(file_message("请粘贴 PEM 私钥块（旧密钥两个，身份密钥四个），完成后按回车；输入过程不会回显。\n"),
                  stdout) == EOF ||
            fflush(stdout) != 0) {
            print_system_error("Cannot display private-key prompt");
            goto cleanup;
        }
        if (cli_terminal_is_echoing_pty()) {
            fputs(file_message("Cannot hide secret input in an MSYS or mintty terminal; use Windows Terminal or redirected stdin\n"), stderr);
            goto cleanup;
        }
        if (!cli_terminal_hide(&original_terminal, &echo_disabled)) {
            print_system_error("Cannot disable private-key echo");
            goto cleanup;
        }
    } else if (fputs(file_message("请粘贴 PEM 公钥块（旧密钥两个，身份密钥四个），完成后按回车：\n"), stdout) == EOF ||
               fflush(stdout) != 0) {
        print_system_error("Cannot display public-key prompt");
        goto cleanup;
    }

    /*
     * Two blocks are a legacy key and four an identity key. After the second
     * block, an empty line or EOF ends the paste, another BEGIN line goes on
     * to four, and any other line is kept for the next prompt.
     */
    while (end_markers < 4U) {
        int after_legacy = end_markers == 2U && identity_paste == 0;

        if (!read_pasted_key_line(&line, &line_length, &line_capacity,
                                  after_legacy)) {
            goto cleanup;
        }
        if (line == NULL) {
            break;
        }
        if (after_legacy && strstr(line, "-----BEGIN ") == NULL) {
            if (strspn(line, " \t\r\n") != line_length) {
                line[strcspn(line, "\r\n")] = '\0';
                cli_pending_line = strdup(line);
                if (cli_pending_line == NULL) {
                    print_system_error("Cannot allocate input buffer");
                    goto cleanup;
                }
            }
            break;
        }
        if (after_legacy) {
            identity_paste = 1;
        }
        if (private_key != 0 &&
            (strstr(line, "-----BEGIN ENCRYPTED PRIVATE KEY-----") != NULL ||
             strstr(line, "-----END ENCRYPTED PRIVATE KEY-----") != NULL)) {
            fputs(file_message("Encrypted PKCS#8 PEM cannot be pasted; use an NKPR private-key file instead\n"), stderr);
            goto cleanup;
        }
        if (line_length > MAX_PASTED_KEY_SIZE - total_size) {
            fprintf(stderr, file_message("Pasted key exceeds the size limit\n"));
            goto cleanup;
        }
        if (!file_write_all(output, line, line_length)) {
            goto cleanup;
        }
        total_size += line_length;
        if (strstr(line, end_marker) != NULL) {
            ++end_markers;
        }
        secure_free(line, line_capacity);
        line = NULL;
        line_length = 0U;
        line_capacity = 0U;
    }

    if (echo_disabled != 0) {
        if (!cli_terminal_restore(&original_terminal, 1)) {
            print_system_error("Cannot restore terminal echo");
            goto cleanup;
        }
        echo_disabled = 0;
        if (fputc('\n', stdout) == EOF || fflush(stdout) != 0) {
            print_system_error("Cannot update terminal output");
            goto cleanup;
        }
    }
    if (fflush(output) != 0) {
        print_system_error("Cannot flush temporary key file");
        goto cleanup;
    }
    if (fclose(output) != 0) {
        output = NULL;
        print_system_error("Cannot close temporary key file");
        goto cleanup;
    }
    output = NULL;
    cli_paste_release_handle();

    *temporary_path = strdup(path);
    if (*temporary_path == NULL) {
        print_system_error("Cannot allocate temporary key path");
        goto cleanup;
    }
    success = 1;

cleanup:
    if (echo_disabled != 0) {
        if (!cli_terminal_restore(&original_terminal, 1)) {
            print_system_error("Cannot restore terminal echo");
        }
        (void)fputc('\n', stdout);
        (void)fflush(stdout);
    }
    secure_free(line, line_capacity);
    if (output != NULL) {
        (void)fclose(output);
    } else if (descriptor >= 0) {
        (void)close(descriptor);
    }
    cli_paste_release_handle();
    if (success == 0) {
        if (path != NULL) {
            (void)unlink(path);
        }
        free(*temporary_path);
        *temporary_path = NULL;
    }
    free(path);
    if (success == 0 && directory != NULL) {
        (void)rmdir(directory);
    }
    if (success == 0) {
        cli_paste_untrack();
    }
    free(directory);
    return success;
}

static int select_key_input(int private_key,
                            char **key_path,
                            int *temporary)
{
    char *choice;

    *key_path = NULL;
    *temporary = 0;
    printf(file_message("\n1. 选择%s输入方式：\n"
           "[1] %s文件路径\n"
           "[2] 粘贴%s内容\n"),
           private_key != 0 ? file_message("私钥") : file_message("公钥"),
           private_key != 0 ? file_message("私钥") : file_message("公钥"),
           private_key != 0 ? file_message("私钥") : file_message("公钥"));
    choice = read_prompt_line(file_message("请选择 [1/2]："));
    if (choice == NULL) {
        return 0;
    }
    if (strcmp(choice, "1") == 0) {
        free(choice);
        *key_path = read_prompt_line(
            private_key != 0 ? file_message("请输入私钥文件路径（支持 .enc）：")
                             : file_message("请输入公钥文件路径："));
        if (*key_path == NULL || (*key_path)[0] == '\0') {
            fprintf(stderr, file_message("密钥文件路径不能为空\n"));
            free(*key_path);
            *key_path = NULL;
            return 0;
        }
        return 1;
    }
    if (strcmp(choice, "2") == 0) {
        free(choice);
        if (!collect_pasted_key(private_key, key_path)) {
            return 0;
        }
        *temporary = 1;
        return 1;
    }

    fprintf(stderr, file_message("无效选择\n"));
    free(choice);
    return 0;
}

static void cleanup_key_input(char *key_path, int temporary)
{
    if (temporary != 0 && key_path != NULL) {
        char *directory = strdup(key_path);
        char *separator;

        if (unlink(key_path) != 0) {
            print_system_error("Cannot remove temporary key file");
        }
        if (directory != NULL) {
            separator = strrchr(directory, '/');
            if (separator != NULL) {
                *separator = '\0';
                if (rmdir(directory) != 0) {
                    print_system_error(
                        "Cannot remove private temporary directory");
                }
            }
            free(directory);
        }
        cli_paste_untrack();
    }
    free(key_path);
}

static const char *path_basename(const char *path)
{
    const char *separator = strrchr(path, '/');

#ifdef _WIN32
    const char *backslash = strrchr(path, '\\');
    if (backslash != NULL && (separator == NULL || backslash > separator)) separator = backslash;
#endif
    return separator != NULL ? separator + 1 : path;
}

static char *interactive_encrypt_output_path(const char *input_path)
{
    static const char directory[] = "encrypted";
    static const char suffix[] = ".nkem";
    const char *filename = path_basename(input_path);
    size_t filename_len = strlen(filename);
    size_t output_len;
    char *output_path;

    if (filename_len == 0U) {
        fprintf(stderr, file_message("输入路径不包含文件名\n"));
        return NULL;
    }
    if (filename_len >
        SIZE_MAX - sizeof(directory) - sizeof(suffix)) {
        fprintf(stderr, file_message("输出路径长度溢出\n"));
        return NULL;
    }
    output_len = sizeof(directory) + filename_len + sizeof(suffix);
    output_path = malloc(output_len);
    if (output_path == NULL) {
        print_system_error("Cannot allocate output path");
        return NULL;
    }
    if (snprintf(output_path, output_len, "%s/%s%s",
                 directory, filename, suffix) < 0) {
        fprintf(stderr, file_message("无法构造输出路径\n"));
        free(output_path);
        return NULL;
    }
    return output_path;
}

static char *interactive_decrypt_output_path(const char *input_path)
{
    static const char directory[] = "plaintext";
    static const char suffix[] = ".nkem";
    const char *filename = path_basename(input_path);
    size_t filename_len = strlen(filename);
    const size_t suffix_len = sizeof(suffix) - 1U;
    size_t plaintext_filename_len;
    size_t allocation_size;
    char *output_path;

    if (filename_len <= suffix_len ||
        strcmp(filename + filename_len - suffix_len, suffix) != 0) {
        fprintf(stderr, file_message("输入文件必须以 .nkem 结尾\n"));
        return NULL;
    }
    plaintext_filename_len = filename_len - suffix_len;
    if (plaintext_filename_len >
        SIZE_MAX - sizeof(directory) - 1U) {
        fprintf(stderr, file_message("输出路径长度溢出\n"));
        return NULL;
    }
    allocation_size = sizeof(directory) +
                      plaintext_filename_len + 1U;
    output_path = malloc(allocation_size);
    if (output_path == NULL) {
        print_system_error("Cannot allocate output path");
        return NULL;
    }
    memcpy(output_path, directory, sizeof(directory) - 1U);
    output_path[sizeof(directory) - 1U] = '/';
    memcpy(output_path + sizeof(directory), filename,
           plaintext_filename_len);
    output_path[sizeof(directory) + plaintext_filename_len] = '\0';
    return output_path;
}

static int interactive_encrypt(void)
{
    char *key_path = NULL;
    char *input_path = NULL;
    char *output_path = NULL;
    int temporary = 0;
    int success = 0;

    if (!select_key_input(0, &key_path, &temporary)) {
        goto cleanup;
    }
    input_path = read_prompt_line(file_message("请输入待加密文件路径："));
    if (input_path == NULL || input_path[0] == '\0') {
        fprintf(stderr, file_message("输入文件路径不能为空\n"));
        goto cleanup;
    }
    if (!ensure_directory("encrypted", 0700)) {
        goto cleanup;
    }
    output_path = interactive_encrypt_output_path(input_path);
    if (output_path == NULL) {
        goto cleanup;
    }
    printf(file_message("输出文件：%s\n"), file_display_safe_path(output_path));
    {
        const char *recipients[1];

        recipients[0] = key_path;
        success = cli_run_hybrid_encrypt(input_path, output_path, recipients,
                                         1U, NULL, 0, 0);
    }

cleanup:
    cleanup_key_input(key_path, temporary);
    free(input_path);
    free(output_path);
    return success;
}

static int interactive_decrypt(void)
{
    char *key_path = NULL;
    char *input_path = NULL;
    char *output_path = NULL;
    int temporary = 0;
    int success = 0;

    if (!select_key_input(1, &key_path, &temporary)) {
        goto cleanup;
    }
    input_path = read_prompt_line(file_message("请输入 .nkem 文件路径："));
    if (input_path == NULL || input_path[0] == '\0') {
        fprintf(stderr, file_message("输入文件路径不能为空\n"));
        goto cleanup;
    }
    output_path = interactive_decrypt_output_path(input_path);
    if (output_path == NULL) {
        goto cleanup;
    }
    if (!ensure_directory("plaintext", 0700)) {
        goto cleanup;
    }
    {
        int exists = 0;
        if (!file_path_exists(output_path, &exists)) {
            print_system_error("Cannot check the output file path");
            goto cleanup;
        }
        if (exists != 0) {
            fprintf(stderr, file_message("Output already exists; move or remove it before decrypting: %s\n"),
                    file_display_safe_path(output_path));
            goto cleanup;
        }
    }
    printf(file_message("输出文件：%s\n"), file_display_safe_path(output_path));
    {
        int previous_policy = file_set_output_no_replace(1);
        success = cli_run_hybrid_decrypt(input_path, output_path, key_path,
                                         NULL);
        (void)file_set_output_no_replace(previous_policy);
    }

cleanup:
    cleanup_key_input(key_path, temporary);
    free(input_path);
    free(output_path);
    return success;
}

static int interactive_fingerprint(void)
{
    char *key_path = NULL;
    int temporary = 0;
    int success = select_key_input(0, &key_path, &temporary) &&
                  print_fingerprint(key_path);

    cleanup_key_input(key_path, temporary);
    return success;
}

int cli_run_interactive_menu(void)
{
    int last_success = 1;
    for (;;) {
        char *choice;

        printf(file_message("====================\n"
               "      NekoKEM\n"
               "====================\n"
               "\n"
               "1. 生成密钥\n"
               "2. 加密文件\n"
               "3. 解密文件\n"
               "4. 查看公钥指纹\n"
               "5. 退出\n"
               "\n"));
        choice = read_prompt_line(file_message("请选择 [1-5]："));
        if (choice == NULL) {
            return cli_input_eof() != 0 ? last_success : 0;
        }
        if (strcmp(choice, "1") == 0) {
            last_success = generate_hybrid_keypair(1, 0);
        } else if (strcmp(choice, "2") == 0) {
            last_success = interactive_encrypt();
        } else if (strcmp(choice, "3") == 0) {
            last_success = interactive_decrypt();
        } else if (strcmp(choice, "4") == 0) {
            last_success = interactive_fingerprint();
        } else if (strcmp(choice, "5") == 0) {
            free(choice);
            return last_success;
        } else {
            fprintf(stderr, file_message("无效选择，请输入 1 到 5。\n"));
        }
        free(choice);
    }
}
