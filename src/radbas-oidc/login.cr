# The result of a login: the verified claims of the ID token and the tokens they came with.
record Radbas::OIDC::Login, claims : Claims, tokens : Tokens
