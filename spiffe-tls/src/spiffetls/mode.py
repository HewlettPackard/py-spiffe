"""
(C) Copyright 2021 Hewlett Packard Enterprise Development LP

Licensed under the Apache License, Version 2.0 (the "License"); you may
not use this file except in compliance with the License. You may obtain
a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
"""

from enum import Enum, auto


class ServerTlsMode(Enum):
    """
    Represents the TLS modes that can be used for setting up TLS connections on the Server.

    Modes:
        TLS: The server doesn't require the client to present a TLS certificate. Use this mode for traditional TLS
             where client authentication is not necessary. Suitable for public-facing services where client identity
             verification is not required.

        MTLS: The server requires client authentication using certificates provided by the SPIFFE Workload API. Use this
              mode for mutual TLS (mTLS) where both server and client identities must be verified. Ideal for secure,
              internal communication between services in a SPIFFE-enabled environment.

        MTLS_WEB: Deprecated. Behaves like MTLS: clients must present an X509-SVID, and certificates
                  from the system's trust store do not authenticate them.
                  Using it in listen() emits a FutureWarning.
    """

    TLS = auto()
    MTLS = auto()
    MTLS_WEB = auto()


class ClientTlsMode(Enum):
    """
    Represents the TLS modes that can be used for setting up TLS connections on the Client.

    Modes:
        TLS: The server is authenticated using a certificate provided by the SPIFFE Workload API. This mode ensures that
             the client can securely communicate with a server that presents a SPIFFE identity.

        TLS_WEB: Deprecated. Behaves like TLS: the server must present an X509-SVID, and certificates
                 from the system's trust store do not authenticate it. It cannot be used to reach web PKI services.
                 Using it in dial() emits a FutureWarning.
    """

    TLS = auto()
    TLS_WEB = auto()
