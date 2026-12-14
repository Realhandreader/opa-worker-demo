import { errors, importJWK, jwtVerify } from "jose";

export async function verifyApproval(token: string | null, publicX: string | undefined, id: string, audience = "demo-gateway") {
  if (!token) return { error: "JWS required", status: 403 } as const;
  if (token.length > 2048) return { error: "Invalid JWS", status: 403 } as const;
  if (!publicX) return { error: "Verifier unavailable", status: 503 } as const;
  try {
    const key = await importJWK({kty:"OKP", crv:"Ed25519", x:publicX}, "Ed25519");
    const { payload, protectedHeader } = await jwtVerify(token, key, {
      algorithms: ["Ed25519"], typ: "demo-label+jwt",
      issuer: "demo-editor", audience,
      requiredClaims: ["iat", "exp", "document_id", "classification", "sha256"],
      maxTokenAge: 60
    });
    if (payload.aud !== audience || protectedHeader.kid !== "stage" || payload.document_id !== id ||
        typeof payload.iat !== "number" || typeof payload.exp !== "number" ||
        payload.exp <= payload.iat || payload.exp - payload.iat > 60 ||
        typeof payload.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(payload.sha256) ||
        typeof payload.classification !== "string") {
      return { error: "JWS context mismatch", status: 403 } as const;
    }
    const traceId = payload.trace_id;
    if (traceId !== undefined && (typeof traceId !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(traceId)))
      return {error:"JWS context mismatch",status:403} as const;
    return {
      traceId,
      classification: payload.classification, sha256: payload.sha256,
      subject: payload.subject, managedDevice: payload.managed_device
    };
  } catch (e) {
    if (e instanceof errors.JWTExpired) return { error: "JWS expired", status: 403 } as const;
    return { error: "Invalid JWS", status: 403 } as const;
  }
}
