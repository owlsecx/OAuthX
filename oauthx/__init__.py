# OAuthX — offline OAuth 2.0 / OpenID Connect configuration auditor.
#
# Reads provider metadata, client registrations and framework configs
# (Keycloak, Azure, Google, Spring, Django, Authlib), redirect-URI lists and
# captured authorize/token requests, and reports misconfigurations against
# RFC 9700, RFC 6819, RFC 7636, RFC 8252 and OIDC Core. Read-only and offline;
# the network is touched only when you ask for it with --fetch.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

__all__ = ["__version__", "__author__", "__website__", "__license__"]
