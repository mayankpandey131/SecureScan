
export type CertificateValidationResult = {
  hostnameValid: boolean;
  trusted: boolean;
  expired: boolean;
  notYetValid: boolean;
  valid: boolean;
};

export function evaluateCertificate(input: {
  validFrom: Date | null;
  validTo: Date | null;
  hostnameValid: boolean;
  trusted: boolean;
  now?: number;
}): CertificateValidationResult {
  const now = input.now ?? Date.now();

  const notYetValid =
    input.validFrom !== null &&
    input.validFrom.getTime() > now;

  const expired =
    input.validTo !== null &&
    input.validTo.getTime() < now;

  const datesValid =
    input.validFrom !== null &&
    input.validTo !== null &&
    !notYetValid &&
    !expired;

  return {
    hostnameValid: input.hostnameValid,
    trusted: input.trusted,
    expired,
    notYetValid,
    valid:
      input.trusted &&
      input.hostnameValid &&
      datesValid,
  };
}
