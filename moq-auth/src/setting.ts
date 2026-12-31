// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * The value of a setting from the environment. The name with the prefix CALL_AUTH_ comes
 * first, then the name without it. The prefix lets the access service share one file of
 * settings with the other programs of the call server (call.env). The name
 * MOQ_AUTH_PRIVATE_KEY is also read as CALL_AUTH_PRIVATE_KEY, and ALLOWED_ORIGINS as
 * CALL_AUTH_ORIGINS. An empty value counts as absent.
 */
const PREFIXED: Record<string, string> = {
  MOQ_AUTH_PRIVATE_KEY: "CALL_AUTH_PRIVATE_KEY",
  ALLOWED_ORIGINS: "CALL_AUTH_ORIGINS",
};

export function setting(name: string): string | undefined {
  const prefixed = PREFIXED[name] ?? `CALL_AUTH_${name}`;
  for (const n of [prefixed, name]) {
    const v = process.env[n];
    if (v !== undefined && v !== "") return v;
  }
  return undefined;
}
