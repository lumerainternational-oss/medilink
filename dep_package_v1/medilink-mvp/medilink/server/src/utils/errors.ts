/**
 * Typed application errors. Every public-facing error has a stable code so
 * mobile/web clients can branch and i18next can translate.
 */
export type ErrorCode =
  // auth
  | 'AUTH_001_INVALID_CREDENTIALS'
  | 'AUTH_002_OTP_INVALID'
  | 'AUTH_003_OTP_EXPIRED'
  | 'AUTH_004_TOKEN_INVALID'
  | 'AUTH_005_TOKEN_EXPIRED'
  | 'AUTH_006_TOTP_REQUIRED'
  | 'AUTH_007_TOTP_INVALID'
  | 'AUTH_008_RATE_LIMITED'
  | 'AUTH_009_ACCOUNT_LOCKED'
  | 'AUTH_010_FORBIDDEN'
  // patient / cnic
  | 'PAT_001_CNIC_DUPLICATE'
  | 'PAT_002_CNIC_OCR_MISMATCH'
  | 'PAT_003_NOT_FOUND'
  | 'PAT_004_PENDING_VERIFICATION'
  // doctor / pmdc
  | 'DOC_001_PMDC_DUPLICATE'
  | 'DOC_002_NOT_VERIFIED'
  | 'DOC_003_CERT_REVOKED'
  // prescription
  | 'RX_001_DRUG_INTERACTION'
  | 'RX_002_ALLERGY_HIT'
  | 'RX_003_CONTROLLED_REQUIRES_TOTP'
  | 'RX_004_DRAP_LIMIT_EXCEEDED'
  | 'RX_005_NOT_FOUND'
  | 'RX_006_ALREADY_FULFILLED'
  | 'RX_007_EXPIRED'
  | 'RX_008_SIGNATURE_INVALID'
  | 'RX_009_PRESCRIPTION_AMENDED'
  | 'RX_010_UNAUTHORIZED_AMEND'
  | 'RX_011_FULFILLED_CANNOT_AMEND'
  // consent
  | 'CON_001_INVALID_TOKEN'
  | 'CON_002_EXPIRED'
  | 'CON_003_REVOKED'
  | 'CON_004_WALKIN_PENDING'
  | 'CON_005_WALKIN_DECLINED'
  | 'CON_006_WALKIN_RATE_LIMITED'
  // validation
  | 'VAL_001_BAD_REQUEST'
  | 'VAL_002_MISSING_FIELD'
  // server
  | 'SRV_001_INTERNAL'
  | 'SRV_002_DEPENDENCY_DOWN'
  | 'SRV_003_NOT_FOUND';

export interface AppErrorOpts {
  code: ErrorCode;
  status: number;
  message: string;
  details?: Record<string, unknown>;
}

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly details?: Record<string, unknown>;
  constructor(opts: AppErrorOpts) {
    super(opts.message);
    this.name = 'AppError';
    this.code = opts.code;
    this.status = opts.status;
    this.details = opts.details;
  }
  static badRequest(code: ErrorCode, message: string, details?: Record<string, unknown>) {
    return new AppError({ code, status: 400, message, details });
  }
  static unauthorized(code: ErrorCode = 'AUTH_004_TOKEN_INVALID', message = 'Unauthorized') {
    return new AppError({ code, status: 401, message });
  }
  static forbidden(code: ErrorCode = 'AUTH_010_FORBIDDEN', message = 'Forbidden') {
    return new AppError({ code, status: 403, message });
  }
  static notFound(code: ErrorCode = 'SRV_003_NOT_FOUND', message = 'Not found') {
    return new AppError({ code, status: 404, message });
  }
  static conflict(code: ErrorCode, message: string, details?: Record<string, unknown>) {
    return new AppError({ code, status: 409, message, details });
  }
  static rateLimited(code: ErrorCode = 'AUTH_008_RATE_LIMITED', message = 'Too many requests') {
    return new AppError({ code, status: 429, message });
  }
  static internal(message = 'Internal server error') {
    return new AppError({ code: 'SRV_001_INTERNAL', status: 500, message });
  }
}
