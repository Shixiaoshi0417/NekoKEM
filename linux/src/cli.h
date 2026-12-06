#ifndef NEKOKEM_CLI_H
#define NEKOKEM_CLI_H

#include <stddef.h>

/*
 * Termination signals (Ctrl+C on Windows) restore terminal echo and remove a
 * pasted key and partial outputs before the process dies; Ctrl+Z shows input
 * again while stopped. Call once at start, before any prompt.
 */
void cli_install_interrupt_handlers(void);
/* Disable process dumps before reading key material or passwords. */
int cli_disable_core_dumps(void);
void cli_print_help(const char *program);
void cli_print_usage(const char *program);

int cli_run_interactive_menu(void);
/* replace != 0 rotates existing keys; otherwise they are never replaced. */
int cli_run_hybrid_keygen(int replace);
/*
 * One key writes v3 and more write v4 with unsigned_output; otherwise the
 * file is NKEM v5 signed with sign_key_path (keys/private.key.enc if NULL).
 * legacy_key accepts an NKPR v1 or v2 signing key at another path.
 */
int cli_run_hybrid_encrypt(const char *input_path,
                           const char *output_path,
                           const char *const *public_key_paths,
                           size_t public_key_count,
                           const char *sign_key_path,
                           int unsigned_output,
                           int legacy_key);

typedef struct {
    const char *const *trusted_paths;
    size_t trusted_count;
    int require_signature;
    int require_trusted;
    const char *save_signer_path;
    /* Accept an NKPR v1 or v2 private key at a path other than the own key. */
    int legacy_private_key;
} CliVerifyOptions;

/* verify may be NULL: report the signature status without a policy. */
int cli_run_hybrid_decrypt(const char *input_path,
                           const char *output_path,
                           const char *private_key_path,
                           const CliVerifyOptions *verify);
typedef struct {
    const char *const *trusted_paths;
    size_t trusted_count;
    int require_signature;
    int require_trusted;
    int legacy_private_key;
    int unsigned_output;
    /* Leave out the original file name the input records. */
    int drop_name;
} CliReencryptOptions;

/*
 * Opens the input with private_key_path (keys/private.key.enc if NULL) and
 * encrypts it again for the listed keys, signed with the same key unless
 * unsigned_output. output_path may be input_path.
 */
int cli_run_hybrid_reencrypt(const char *input_path,
                             const char *output_path,
                             const char *const *public_key_paths,
                             size_t public_key_count,
                             const char *private_key_path,
                             const CliReencryptOptions *reencrypt);
/*
 * NULL paths mean keys/public.key and keys/private.key.enc. An NKPR v1 or v2
 * key at another path is unlocked only with legacy_key, as for decryption.
 */
int cli_run_upgrade_key(const char *public_key_path,
                        const char *private_key_path,
                        int legacy_key);
/* The same paths and legacy rule as cli_run_upgrade_key; asks for the
 * current password, then the new one twice. */
int cli_run_change_password(const char *public_key_path,
                            const char *private_key_path,
                            int legacy_key);
int cli_run_export_legacy_public_key(const char *public_key_path,
                                     const char *output_path);
/* Writes keys/private.key.enc as NKPR v2 (or v1) for NekoKEM 5.2 and earlier. */
int cli_run_export_legacy_private_key(const char *output_path);
int cli_run_fingerprint(const char *public_key_path);

#endif
