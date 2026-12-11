module Radbas::OIDC
  # Base class of the errors of this library.
  class Error < Exception
  end

  # The provider couldn't be reached or answered badly: a server-side problem, which the user can't
  # fix by logging in again.
  class ProviderError < Error
  end

  # Discovery failed: the provider couldn't be reached, answered badly, named another issuer, or
  # offers an endpoint without https or no PKCE with `S256`.
  class DiscoveryError < ProviderError
  end

  # The login was refused: the provider refused the authorization or the code, the callback doesn't
  # belong to the authorization request, or the ID token failed verification.
  class VerificationError < Error
  end

  # The provider answered the authorization request with an error (RFC 6749, section 4.1.2.1),
  # e.g. `access_denied` when the user declined, or `login_required`.
  class AuthorizationError < VerificationError
    # The error code, e.g. `access_denied`.
    getter error : String
    # The provider's `error_description`, if any: for developers, not for users.
    getter description : String?

    def initialize(@error : String, @description : String? = nil)
      super(["the provider refused the authorization: #{@error}", @description].compact.join(": "))
    end
  end
end
