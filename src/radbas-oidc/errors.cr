module Radbas::OIDC
  # Base class of the errors of this library.
  class Error < Exception
  end

  # The provider couldn't be reached or answered badly: a server-side problem, which the user can't
  # fix by logging in again.
  class ProviderError < Error
  end

  # Discovery failed: the provider couldn't be reached, answered badly, or named another issuer.
  class DiscoveryError < ProviderError
  end

  # The login was refused: the provider refused the code, or the ID token failed verification.
  class VerificationError < Error
  end
end
