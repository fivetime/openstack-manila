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

import datetime
import os
import tempfile
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography import x509
import ddt
from oslo_config import cfg
from oslo_utils import timeutils

from manila import exception
from manila.share import access_certificates
from manila import test

CONF = cfg.CONF
PROJECT = '0af1' * 8
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def _name(common_name):
    return x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])


def _private_bytes(key, encoding=PEM):
    return key.private_bytes(
        encoding, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def _make_ca(key=None, ca=True, days=3650):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name('fake-ca')).issuer_name(_name('fake-ca'))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    ).sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey)
           else hashes.SHA256())
    return certificate, key


def _make_csr(key=None, pem=True):
    key = key or ec.generate_private_key(ec.SECP256R1())
    # What a client asks for must not get into the certificate.
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name('somebody-else'))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier('urn:openstack:project:other'),
            x509.DNSName('other.example.org')]), False)
    ).sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey)
           else hashes.SHA256())
    return csr.public_bytes(PEM).decode() if pem else csr, key


@ddt.ddt
class IssuerTestCase(test.TestCase):

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.ca_certificate, self.ca_key = _make_ca()
        self._configure(self.ca_certificate, self.ca_key)
        self.issuer = access_certificates.Issuer()

    def _write(self, name, data):
        path = os.path.join(self.dir.name, name)
        with open(path, 'wb') as f:
            f.write(data)
        return path

    def _configure(self, certificate, key):
        CONF.set_default(
            'ca_certificate',
            self._write('ca.crt', certificate.public_bytes(PEM)),
            access_certificates.GROUP)
        CONF.set_default(
            'ca_private_key', self._write('ca.key', _private_bytes(key)),
            access_certificates.GROUP)

    def _issue(self, csr=None):
        issued = self.issuer.issue(csr or _make_csr()[0], PROJECT)
        return issued, x509.load_pem_x509_certificate(
            issued['certificate'].encode())

    def test_project_access_to(self):
        self.assertEqual(
            'URI:urn:openstack:project:' + PROJECT,
            access_certificates.project_access_to(PROJECT))

    @ddt.data(ec.generate_private_key(ec.SECP256R1()),
              ec.generate_private_key(ec.SECP384R1()),
              rsa.generate_private_key(65537, 2048),
              ed25519.Ed25519PrivateKey.generate())
    def test_issue(self, client_key):
        csr = _make_csr(client_key)[0]
        now = timeutils.utcnow(with_timezone=True)

        issued, certificate = self._issue(csr)

        certificate.verify_directly_issued_by(self.ca_certificate)
        self.assertEqual(client_key.public_key(), certificate.public_key())
        self.assertEqual(_name(PROJECT), certificate.subject)
        extensions = {e.oid: e for e in certificate.extensions}
        self.assertEqual(6, len(extensions))
        self.assertEqual(
            ['urn:openstack:project:' + PROJECT],
            certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(
                    x509.UniformResourceIdentifier))
        self.assertEqual(
            1, len(certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value))
        basic = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints)
        self.assertTrue(basic.critical)
        self.assertFalse(basic.value.ca)
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        self.assertTrue(usage.critical)
        self.assertTrue(usage.value.digital_signature)
        self.assertFalse(usage.value.key_cert_sign)
        self.assertEqual(
            [x509.ExtendedKeyUsageOID.CLIENT_AUTH],
            list(certificate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage).value))
        self.assertLess(certificate.not_valid_before_utc, now)
        expires_in = certificate.not_valid_after_utc - now
        self.assertTrue(datetime.timedelta(days=89, hours=23) < expires_in <=
                        datetime.timedelta(days=90, seconds=5))
        self.assertEqual(certificate.not_valid_after_utc,
                         issued['expires_at'])
        self.assertEqual('%x' % certificate.serial_number,
                         issued['serial_number'])
        self.assertEqual('URI:urn:openstack:project:' + PROJECT,
                         issued['access_to'])
        self.assertIsNone(issued['ca_certificates'])

    @ddt.data(rsa.generate_private_key(65537, 2048),
              ed25519.Ed25519PrivateKey.generate())
    def test_issue_other_ca_keys(self, ca_key):
        ca_certificate, ca_key = _make_ca(ca_key)
        self._configure(ca_certificate, ca_key)

        certificate = self._issue()[1]

        certificate.verify_directly_issued_by(ca_certificate)

    def test_issue_again_for_the_same_request(self):
        # This is how a client renews its certificate and keeps its key.
        csr, key = _make_csr()

        first, second = self._issue(csr)[1], self._issue(csr)[1]

        self.assertEqual(key.public_key(), first.public_key())
        self.assertEqual(key.public_key(), second.public_key())
        self.assertNotEqual(first.serial_number, second.serial_number)

    def test_issue_validity(self):
        CONF.set_default('validity_days', 7, access_certificates.GROUP)
        now = timeutils.utcnow(with_timezone=True)

        expires_in = self._issue()[0]['expires_at'] - now

        self.assertTrue(datetime.timedelta(days=6, hours=23) < expires_in <=
                        datetime.timedelta(days=7, seconds=5))

    def test_issue_does_not_outlast_ca(self):
        ca_certificate, ca_key = _make_ca(days=10)
        self._configure(ca_certificate, ca_key)

        issued = self._issue()[0]

        self.assertEqual(ca_certificate.not_valid_after_utc,
                         issued['expires_at'])

    def test_issue_ca_expired(self):
        ca_certificate, ca_key = _make_ca(days=0)
        self._configure(ca_certificate, ca_key)
        self.mock_object(
            timeutils, 'utcnow', mock.Mock(
                return_value=ca_certificate.not_valid_after_utc +
                datetime.timedelta(seconds=1)))

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_server_ca_certificates(self):
        pem = (self.ca_certificate.public_bytes(PEM) +
               _make_ca()[0].public_bytes(PEM))
        CONF.set_default('server_ca_certificates',
                         self._write('server-ca.crt', pem),
                         access_certificates.GROUP)

        self.assertEqual(pem.decode(), self._issue()[0]['ca_certificates'])

    @ddt.data(b'', b'not a certificate')
    def test_issue_server_ca_certificates_invalid(self, content):
        CONF.set_default('server_ca_certificates',
                         self._write('server-ca.crt', content),
                         access_certificates.GROUP)

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_not_configured(self):
        CONF.set_default('ca_certificate', None, access_certificates.GROUP)
        CONF.set_default('ca_private_key', None, access_certificates.GROUP)

        self.assertRaises(exception.AccessCertificateNotAvailable,
                          self._issue)

    @ddt.data('ca_certificate', 'ca_private_key')
    def test_issue_half_configured(self, option):
        CONF.set_default(option, None, access_certificates.GROUP)

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_file_missing(self):
        CONF.set_default('ca_private_key',
                         os.path.join(self.dir.name, 'nothing'),
                         access_certificates.GROUP)

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_key_of_another_ca(self):
        self._configure(self.ca_certificate, _make_ca()[1])

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_certificate_is_no_ca(self):
        self._configure(*_make_ca(ca=False))

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_private_key_is_garbage(self):
        CONF.set_default('ca_private_key', self._write('ca.key', b'nothing'),
                         access_certificates.GROUP)

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)

    def test_issue_ca_replaced(self):
        self._issue()
        ca_certificate, ca_key = _make_ca()
        self._configure(ca_certificate, ca_key)
        # Do not depend on the resolution of the file system's clock.
        stat = os.stat(CONF.access_certificates.ca_certificate)
        os.utime(CONF.access_certificates.ca_certificate,
                 ns=(stat.st_atime_ns, stat.st_mtime_ns + 10 ** 9))

        certificate = self._issue()[1]

        certificate.verify_directly_issued_by(ca_certificate)

    def test_issue_ca_read_once(self):
        self.mock_object(self.issuer, '_load_ca', mock.Mock(
            side_effect=self.issuer._load_ca))

        self._issue()
        self._issue()

        self.issuer._load_ca.assert_called_once_with()

    @ddt.data(None, 1, b'bytes', '', 'not a request', 'x' * 20000)
    def test_issue_csr_invalid(self, csr):
        self.assertRaises(exception.InvalidInput,
                          self.issuer.issue, csr, PROJECT)

    def test_issue_csr_is_a_certificate(self):
        self.assertRaises(
            exception.InvalidInput, self.issuer.issue,
            self.ca_certificate.public_bytes(PEM).decode(), PROJECT)

    def test_issue_csr_signature_invalid(self):
        csr, key = _make_csr(pem=False)
        der = bytearray(csr.public_bytes(DER))
        der[-1] ^= 1
        pem = x509.load_der_x509_csr(bytes(der)).public_bytes(PEM).decode()

        self.assertRaises(exception.InvalidInput,
                          self.issuer.issue, pem, PROJECT)

    @ddt.data(rsa.generate_private_key(65537, 1024),
              ec.generate_private_key(ec.SECP256K1()))
    def test_issue_csr_key_refused(self, key):
        self.assertRaises(exception.InvalidInput,
                          self.issuer.issue, _make_csr(key)[0], PROJECT)

    def test_issue_project_cannot_be_named(self):
        self.assertRaises(exception.InvalidInput,
                          self.issuer.issue, _make_csr()[0], 'p' * 65)

    @ddt.data('der', 'pem', 'text')
    def test_issue_from_key_manager(self, form):
        # A key manager returns DER for a certificate and a private key that
        # it knows as such, and what it was given for an opaque secret: a
        # string, if it was stored as text.
        encoding = DER if form == 'der' else PEM
        secrets = {
            'fake-certificate-ref': self.ca_certificate.public_bytes(encoding),
            'fake-private-key-ref': _private_bytes(self.ca_key, encoding),
        }
        if form == 'text':
            secrets = {k: v.decode() for k, v in secrets.items()}
        CONF.set_default('ca_certificate', None, access_certificates.GROUP)
        CONF.set_default('ca_private_key', None, access_certificates.GROUP)
        CONF.set_default('ca_certificate_ref', 'fake-certificate-ref',
                         access_certificates.GROUP)
        CONF.set_default('ca_private_key_ref', 'fake-private-key-ref',
                         access_certificates.GROUP)
        manager = mock.Mock()
        manager.get.side_effect = lambda context, ref: mock.Mock(
            get_encoded=mock.Mock(return_value=secrets[ref]))
        self.mock_object(access_certificates.key_manager, 'API',
                         mock.Mock(return_value=manager))
        self.mock_object(
            access_certificates.ks_loading, 'load_auth_from_conf_options',
            mock.Mock(return_value='fake-auth'))

        certificate = self._issue()[1]
        self._issue()

        certificate.verify_directly_issued_by(self.ca_certificate)
        self.assertEqual(2, manager.get.call_count)
        # As the service, never with the token of the user.
        context = manager.get.call_args[0][0]
        self.assertEqual('fake-auth', context.get_auth_plugin())
        self.assertIsNone(context.auth_token)
        (access_certificates.ks_loading.load_auth_from_conf_options
         .assert_called_with(CONF, 'barbican'))

    def test_issue_key_manager_fails(self):
        CONF.set_default('ca_private_key', None, access_certificates.GROUP)
        CONF.set_default('ca_private_key_ref', 'fake-private-key-ref',
                         access_certificates.GROUP)
        self.mock_object(access_certificates.key_manager, 'API',
                         mock.Mock(side_effect=RuntimeError('unreachable')))
        self.mock_object(
            access_certificates.ks_loading, 'load_auth_from_conf_options')

        self.assertRaises(exception.AccessCertificateAuthorityError,
                          self._issue)
