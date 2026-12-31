// SPDX-FileCopyrightText: 2024 Nostr Nests
// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: MIT AND GPL-3.0-or-later
//
// Changed by NodusRetis: the signing key comes from the environment
// (CALL_AUTH_PRIVATE_KEY or MOQ_AUTH_PRIVATE_KEY) instead of a new key at each start.

import { setting } from "./setting.js";
import {
  importJWK,
  calculateJwkThumbprint,
  SignJWT,
  type JWK,
  type CryptoKey,
} from "jose";

/**
 * MoQ token claims structure.
 * Matches moq-relay's expected JWT claims format.
 */
export interface MoqClaims {
  /** Path prefix for the token scope */
  root: string;
  /** Publish permissions (paths relative to root). Empty string = all under root. */
  put?: string[];
  /** Subscribe permissions (paths relative to root). Empty string = all under root. */
  get?: string[];
  /** Whether this is a cluster node */
  cluster?: boolean;
}

/**
 * Manages JWT signing keys and token generation for MoQ relay auth.
 *
 * On startup, reads the EC P-256 private key of the environment. The public key is
 * exposed as JWKS. Tokens are signed with the private key.
 */
export class TokenService {
  private privateKey!: CryptoKey;
  private publicJwk!: JWK;
  private kid!: string;

  /**
   * Initialize the token service with the ES256 signing key of the environment
   * (MOQ_AUTH_PRIVATE_KEY), written by "moq auth generate --algorithm ES256": a JWK,
   * as JSON or in base64url. Its key ID (kid) goes into every token, so that the
   * token checker, which reads the public key from a file, accepts the tokens after
   * a restart of this service.
   * Must be called before any other method.
   */
  async init(): Promise<void> {
    const raw = setting("MOQ_AUTH_PRIVATE_KEY")?.trim();
    if (!raw) {
      throw new Error("CALL_AUTH_PRIVATE_KEY (or MOQ_AUTH_PRIVATE_KEY) is not set: give the private key written by \"moq auth generate\"");
    }
    const text = raw.startsWith("{") ? raw : Buffer.from(raw, "base64url").toString("utf8");
    const jwk = JSON.parse(text) as JWK;
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.d) {
      throw new Error("MOQ_AUTH_PRIVATE_KEY is not an ES256 private key (EC P-256 JWK)");
    }
    // The file of "moq auth generate" lists the uses of the whole pair (sign and
    // verify); a private key is imported for signing only.
    this.privateKey = (await importJWK(
      { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d },
      "ES256",
    )) as CryptoKey;
    this.kid = jwk.kid ?? (await calculateJwkThumbprint({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, "sha256"));
    this.publicJwk = {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      kid: this.kid,
      alg: "ES256",
      use: "sig",
      key_ops: ["verify"],
    };
  }

  /**
   * Get the JWKS (JSON Web Key Set) containing the public key.
   * This is what moq-relay fetches to validate tokens.
   */
  getJwks(): { keys: JWK[] } {
    return {
      keys: [this.publicJwk],
    };
  }

  /**
   * Sign a JWT token with the given MoQ claims.
   *
   * @param claims - The MoQ-specific claims (root, put, get)
   * @param expiresInSeconds - Token lifetime in seconds (default: 600 = 10 min)
   * @returns Signed JWT string
   */
  async signToken(claims: MoqClaims, expiresInSeconds: number = 600): Promise<string> {
    const now = Math.floor(Date.now() / 1000);

    const jwt = await new SignJWT({
      root: claims.root,
      ...(claims.put && { put: claims.put }),
      ...(claims.get && { get: claims.get }),
      ...(claims.cluster && { cluster: claims.cluster }),
    })
      .setProtectedHeader({ alg: "ES256", kid: this.kid })
      .setIssuedAt(now)
      .setExpirationTime(now + expiresInSeconds)
      .sign(this.privateKey);

    return jwt;
  }
}
