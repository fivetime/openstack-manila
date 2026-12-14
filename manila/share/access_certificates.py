# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""Issue the TLS client certificates that 'cert' access rules admit.

A 'cert' access rule can name the project of the share as the client. A
back end that knows such rules admits a client whose TLS certificate has
that name as a URI. This module signs these certificates.

The name is never taken from the request: it is the project that the share
belongs to. Of the signing request only the public key is used.
"""

import datetime
import os
import threading

from castellan import key_manager
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from keystoneauth1 import loading as ks_loading
from oslo_config import cfg
from oslo_context import context as oslo_context
from oslo_log import log
from oslo_utils import timeutils

from manila import exception
from manila.i18n import _
from manila.keymgr import barbican

LOG = log.getLogger(__name__)

GROUP = 'access_certificates'

access_certificates_opts = [
    cfg.StrOpt('ca_certificate',
               help="File with the certificate, in PEM, of the certificate "
                    "authority that signs the certificates for 'cert' "
                    "access rules. Certificates are issued only if a "
                    "certificate and a private key are set, each either as "
                    "a file or as a reference to the key manager."),
    cfg.StrOpt('ca_private_key',
               help="File with the private key, in PEM and not encrypted, "
                    "of that certificate authority."),
    cfg.StrOpt('ca_certificate_ref',
               help="ID of the certificate of that certificate authority in "
                    "the key manager, instead of 'ca_certificate'."),
    cfg.StrOpt('ca_private_key_ref',
               secret=True,
               help="ID of the private key of that certificate authority in "
                    "the key manager, instead of 'ca_private_key'. It is "
                    "read as the service user of the [barbican] section, "
                    "and only once: restart the service after you replace "
                    "it."),
    cfg.IntOpt('validity_days',
               default=90,
               min=1,
               help="Days for which an issued certificate is valid. It "
                    "never outlasts the certificate authority."),
    cfg.StrOpt('server_ca_certificates',
               help="File with the certificates, in PEM, that a client "
                    "should trust when it verifies the server of a share. "
                    "They are returned with each certificate."),
]

CONF = cfg.CONF
CONF.register_opts(access_certificates_opts, GROUP)

# The name of a project as it stands in a certificate.
PROJECT_URI = 'urn:openstack:project:%s'
# The same name as the 'access_to' of a 'cert' access rule.
PROJECT_ACCESS_TO = 'URI:' + PROJECT_URI

MAX_CSR_LENGTH = 16 * 1024
NOT_BEFORE_MARGIN = datetime.timedelta(minutes=5)


def list_opts():
    return [(GROUP, access_certificates_opts)]


def project_access_to(project_id):
    """The 'access_to' of the rule that admits the clients of a project."""
    return PROJECT_ACCESS_TO % project_id


class _ServiceContext(oslo_context.RequestContext):
    """Lets the key manager authenticate as the service, not as a user."""

    def __init__(self, auth):
        super().__init__()
        self._auth = auth

    def get_auth_plugin(self):
        return self._auth


class Issuer(object):

    def __init__(self, conf=CONF):
        self.conf = conf
        self._lock = threading.Lock()
        self._ca = None
        self._ca_stamp = None

    @property
    def _opts(self):
        return self.conf[GROUP]

    @staticmethod
    def _fail(reason):
        LOG.error("Cannot issue certificates for access rules: %s", reason)
        raise exception.AccessCertificateAuthorityError(reason=reason)

    def _read_file(self, path):
        try:
            with open(path, 'rb') as f:
                return f.read()
        except OSError as e:
            self._fail(_("cannot read %(path)s: %(error)s") %
                       {'path': path, 'error': e.strerror})

    def _read_key_manager(self, ref):
        auth = ks_loading.load_auth_from_conf_options(
            self.conf, barbican.BARBICAN_GROUP)
        try:
            secret = key_manager.API(self.conf).get(
                _ServiceContext(auth), ref).get_encoded()
            # What was stored as text comes back as a string.
            return secret.encode() if isinstance(secret, str) else secret
        except Exception as e:
            LOG.exception("The key manager did not return %s.", ref)
            self._fail(_("the key manager did not return %(ref)s: "
                         "%(error)s") % {'ref': ref, 'error': e})

    def _stamp(self):
        stamp = []
        for path in (self._opts.ca_certificate, self._opts.ca_private_key):
            try:
                stamp.append(path and os.stat(path).st_mtime_ns)
            except OSError:
                stamp.append(None)
        return (self._opts.ca_certificate_ref, self._opts.ca_private_key_ref,
                *stamp)

    def _load_ca(self):
        opts = self._opts
        if opts.ca_certificate:
            certificate = self._read_file(opts.ca_certificate)
        elif opts.ca_certificate_ref:
            certificate = self._read_key_manager(opts.ca_certificate_ref)
        else:
            certificate = None
        if opts.ca_private_key:
            private_key = self._read_file(opts.ca_private_key)
        elif opts.ca_private_key_ref:
            private_key = self._read_key_manager(opts.ca_private_key_ref)
        else:
            private_key = None
        if certificate is None and private_key is None:
            raise exception.AccessCertificateNotAvailable()
        if certificate is None or private_key is None:
            self._fail(_("both the certificate and the private key of the "
                         "certificate authority must be set"))

        # The key manager returns DER for what it stores as a certificate or
        # as a private key, and the bytes as they are for anything else.
        try:
            if b'-----BEGIN' in certificate:
                certificate = x509.load_pem_x509_certificate(certificate)
            else:
                certificate = x509.load_der_x509_certificate(certificate)
            if b'-----BEGIN' in private_key:
                private_key = serialization.load_pem_private_key(
                    private_key, password=None)
            else:
                private_key = serialization.load_der_private_key(
                    private_key, password=None)
        except (ValueError, TypeError) as e:
            self._fail(_("cannot load the certificate authority: %s") % e)

        public_key = private_key.public_key()
        if public_key != certificate.public_key():
            self._fail(_("the private key is not the one of the certificate"))
        if not isinstance(public_key, (ec.EllipticCurvePublicKey,
                                       rsa.RSAPublicKey,
                                       ed25519.Ed25519PublicKey)):
            self._fail(_("the key of the certificate authority must be an "
                         "EC, RSA or Ed25519 key"))
        try:
            is_ca = certificate.extensions.get_extension_for_class(
                x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca:
            self._fail(_("the certificate is not one of a certificate "
                         "authority"))
        return certificate, private_key

    def _get_ca(self):
        with self._lock:
            stamp = self._stamp()
            if self._ca is None or stamp != self._ca_stamp:
                self._ca = self._load_ca()
                self._ca_stamp = stamp
            return self._ca

    def _get_server_ca_certificates(self):
        path = self._opts.server_ca_certificates
        if not path:
            return None
        pem = self._read_file(path)
        try:
            x509.load_pem_x509_certificates(pem)
        except ValueError as e:
            self._fail(_("%(path)s has no certificates in PEM: %(error)s") %
                       {'path': path, 'error': e})
        return pem.decode()

    @staticmethod
    def _load_public_key(csr):
        if not isinstance(csr, str) or len(csr) > MAX_CSR_LENGTH:
            raise exception.InvalidInput(
                reason=_("the signing request must be a string in PEM of at "
                         "most %d characters") % MAX_CSR_LENGTH)
        try:
            request = x509.load_pem_x509_csr(csr.encode())
            valid = request.is_signature_valid
            public_key = request.public_key()
        except Exception:
            # Whatever the parser makes of a request, it is the caller's.
            valid = False
        if not valid:
            raise exception.InvalidInput(
                reason=_("not a signing request in PEM with a valid "
                         "signature"))
        if isinstance(public_key, rsa.RSAPublicKey):
            strong = public_key.key_size >= 2048
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            strong = isinstance(public_key.curve, (
                ec.SECP256R1, ec.SECP384R1, ec.SECP521R1))
        else:
            strong = isinstance(public_key, ed25519.Ed25519PublicKey)
        if not strong:
            raise exception.InvalidInput(
                reason=_("the key must be an RSA key of 2048 bits or more, "
                         "an EC key on P-256, P-384 or P-521, or an Ed25519 "
                         "key"))
        return public_key

    def issue(self, csr, project_id):
        """Sign a client certificate that names a project.

        :param csr: signing request in PEM. Only its public key is used.
        :param project_id: the project that the certificate names.
        :returns: dict with 'certificate' and 'ca_certificates' in PEM, the
            latter None if not configured, 'serial_number', 'expires_at'
            and 'access_to'.
        :raises: AccessCertificateNotAvailable, InvalidInput,
            AccessCertificateAuthorityError
        """
        ca_certificate, ca_private_key = self._get_ca()
        server_ca_certificates = self._get_server_ca_certificates()
        public_key = self._load_public_key(csr)

        now = timeutils.utcnow(with_timezone=True).replace(microsecond=0)
        expires_at = min(
            now + datetime.timedelta(days=self._opts.validity_days),
            ca_certificate.not_valid_after_utc)
        if expires_at <= now:
            self._fail(_("the certificate of the certificate authority has "
                         "expired"))

        try:
            subject = x509.Name([x509.NameAttribute(
                x509.NameOID.COMMON_NAME, project_id)])
            san = x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(PROJECT_URI % project_id)])
        except (ValueError, TypeError):
            raise exception.InvalidInput(
                reason=_("a certificate cannot name project %s") % project_id)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - NOT_BEFORE_MARGIN)
            .not_valid_after(expires_at)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False),
                critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False)
            .add_extension(san, critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key),
                critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_certificate.public_key()),
                critical=False)
        ).sign(
            ca_private_key,
            None if isinstance(ca_private_key, ed25519.Ed25519PrivateKey)
            else hashes.SHA256())

        return {
            'certificate': certificate.public_bytes(
                serialization.Encoding.PEM).decode(),
            'ca_certificates': server_ca_certificates,
            'serial_number': '%x' % certificate.serial_number,
            'expires_at': expires_at,
            'access_to': project_access_to(project_id),
        }
