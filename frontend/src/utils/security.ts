import DOMPurify from 'dompurify';

/**
 * Sanitizes untrusted text/HTML using DOMPurify to prevent DOM-based XSS.
 */
export function sanitizeText(input: string): string {
  if (!input) return '';
  return DOMPurify.sanitize(input, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] }).trim();
}

export function sanitizeHtml(input: string): string {
  if (!input) return '';
  return DOMPurify.sanitize(input);
}

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const IPV6_REGEX =
  /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::1$|^::$/;

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export interface TargetValidationResult {
  valid: boolean;
  errorCode?: 'EMPTY' | 'INVALID_FORMAT' | 'SSRF_BLOCKED' | 'INVALID_IP' | 'INVALID_EMAIL';
  normalizedHost?: string;
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true;
  // 0.0.0.0/8 (Unspecified / current network)
  if (a === 0) return true;
  // 169.254.0.0/16 (Link-local & Cloud Metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 224.0.0.0/4 & 240.0.0.0/4 (Multicast / Reserved)
  if (a >= 224) return true;
  return false;
}

function isBlockedHostname(host: string): boolean {
  const lower = host.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }
  return false;
}

/**
 * Validates target domain/IP input and blocks SSRF-risky loopback, link-local,
 * cloud metadata, and reserved ranges.
 */
export function validateTargetInput(
  rawHost: string,
  rawIp?: string,
  rawEmail?: string
): TargetValidationResult {
  const cleaned = sanitizeText(rawHost)
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .trim()
    .toLowerCase();

  if (!cleaned) {
    return { valid: false, errorCode: 'EMPTY' };
  }

  if (isBlockedHostname(cleaned)) {
    return { valid: false, errorCode: 'SSRF_BLOCKED' };
  }

  if (IPV4_REGEX.test(cleaned)) {
    if (isBlockedIpv4(cleaned)) {
      return { valid: false, errorCode: 'SSRF_BLOCKED' };
    }
  } else if (IPV6_REGEX.test(cleaned)) {
    if (cleaned === '::1' || cleaned === '::' || cleaned.startsWith('fe80:')) {
      return { valid: false, errorCode: 'SSRF_BLOCKED' };
    }
  } else if (!DOMAIN_REGEX.test(cleaned)) {
    return { valid: false, errorCode: 'INVALID_FORMAT' };
  }

  if (rawIp && rawIp.trim()) {
    const cleanIp = sanitizeText(rawIp).trim();
    if (IPV4_REGEX.test(cleanIp)) {
      if (isBlockedIpv4(cleanIp)) {
        return { valid: false, errorCode: 'SSRF_BLOCKED' };
      }
    } else if (IPV6_REGEX.test(cleanIp)) {
      if (cleanIp === '::1' || cleanIp === '::' || cleanIp.startsWith('fe80:')) {
        return { valid: false, errorCode: 'SSRF_BLOCKED' };
      }
    } else {
      return { valid: false, errorCode: 'INVALID_IP' };
    }
  }

  if (rawEmail !== undefined && rawEmail.trim()) {
    if (!EMAIL_REGEX.test(rawEmail.trim())) {
      return { valid: false, errorCode: 'INVALID_EMAIL' };
    }
  }

  return { valid: true, normalizedHost: cleaned };
}
