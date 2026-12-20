/** Shared non-secret plugin constants. */
export const VAULT_VERSION = 1
export const PLUGIN_NAME = 'passwords'
export const VAULT_FILE = 'passwords/vault.json'
export const AUDIT_FILE = 'passwords/audit.log'
export const POLICY_FILE = 'passwords/policy.json'
export const DIR_MODE = 0o700
export const FILE_MODE = 0o600
export const ENV_PREFIX = 'DSH_'
export const MAX_PAGE = 200
export const MAX_ENTRIES = 5000
export const MAX_ATTEMPTS = 5
export const LOCKOUT_MS = 5 * 60_000
export const DEFAULT_AUTO_LOCK_MINUTES = 15
export const SENSITIVITIES = ['low', 'normal', 'high']