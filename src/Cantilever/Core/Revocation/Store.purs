-- | Module: Cantilever.Core.Revocation.Store
-- | Description: In-memory certificate revocation registry, CRL generator,
-- |              and automated OCSP responder dispatcher.
-- |
-- | Maintains active revocation state indexed by serial number, issues updated CRLs,
-- | and processes incoming OCSP status requests with RFC 6960 compliant responses.

module Cantilever.Core.Revocation.Store
  ( RevocationStore
  , emptyRevocationStore
  , recordRevocation
  , lookupRevocation
  , isRevoked
  , allRevocations
  , generateCRLFromStore
  , crlValiditySeconds
  , generateCurrentCRL
  , processOCSPRequest
  ) where

import Prelude

import Cantilever.Core.ASN1.DER (decodeDER)
import Cantilever.Core.ASN1.OID (OID(..))
import Cantilever.Core.ASN1.Types (ASN1(..), ASN1Value(..))
import Cantilever.Core.Crypto.BigInt (BigInt, toString)
import Cantilever.Core.Crypto.BigInt as BigInt
import Cantilever.Core.Crypto.Key (PrivateKey)
import Cantilever.Core.Crypto.Signature (SignatureAlgorithm)
import Cantilever.Core.Revocation.CRL
  ( CRLBuilderConfig
  , encodeCRLReasonExt
  , signCRL
  , buildTBSCertList
  )
import Cantilever.Core.Revocation.OCSP
  ( OCSPRequest
  , RequestItem
  , buildBasicResponse
  )
import Cantilever.Core.Revocation.Types
  ( CRLReason
  , CertificateList
  , OCSPCertStatus(..)
  , OCSPResponse(..)
  , OCSPResponseStatus(..)
  , ResponderId(..)
  , RevokedCertificateEntry
  , SingleResponse
  , crlReasonFromInt
  )
import Cantilever.Core.X509.Extensions (ExtensionValue(..))
import Cantilever.Core.X509.Name (DistinguishedName)
import Cantilever.Core.X509.Types (Certificate)
import Cantilever.Core.X509.Validity (TimeValue, formatTimeValue)
import Data.Array (filter, findMap, fromFoldable)
import Data.Map (Map)
import Data.Map as Map
import Data.Maybe (Maybe(..))

-- | In-memory revocation registry indexing revoked entries by serial string representation.
type RevocationStore =
  { entries :: Map String RevokedCertificateEntry
  }

-- | Constructs an empty revocation store.
emptyRevocationStore :: RevocationStore
emptyRevocationStore =
  { entries: Map.empty
  }

-- | Records a certificate revocation event in the store.
recordRevocation
  :: RevocationStore
  -> BigInt
  -> TimeValue
  -> CRLReason
  -> RevocationStore
recordRevocation store serial revDate reason =
  let
    key = toString serial
    reasonExt = encodeCRLReasonExt reason
    entry =
      { userCertificate: serial
      , revocationDate: revDate
      , crlEntryExtensions: [reasonExt]
      }
    newMap = Map.insert key entry store.entries
  in
    { entries: newMap }

-- | Checks if a given serial number is marked revoked.
isRevoked :: RevocationStore -> BigInt -> Boolean
isRevoked store serial =
  let key = toString serial
  in Map.member key store.entries

-- | Retrieves revocation metadata for a given serial number if revoked.
lookupRevocation :: RevocationStore -> BigInt -> Maybe RevokedCertificateEntry
lookupRevocation store serial =
  let key = toString serial
  in Map.lookup key store.entries

-- | Returns all revoked entries registered in the store.
allRevocations :: RevocationStore -> Array RevokedCertificateEntry
allRevocations store =
  fromFoldable (Map.values store.entries)

-- | Recovers the CRLReason recorded in an entry's reasonCode extension (OID 2.5.29.21).
entryRevocationReason :: RevokedCertificateEntry -> Maybe CRLReason
entryRevocationReason entry = findMap reasonOf entry.crlEntryExtensions
  where
  reasonOf ext = case ext.oid, ext.value of
    OID [ 2, 5, 29, 21 ], RawExtension der -> case decodeDER der of
      Just { element: ASN1 _ (ASN1Raw [ n ]) } -> crlReasonFromInt n
      _ -> Nothing
    _, _ -> Nothing

-- | Builds and signs a fresh CRL containing all revoked entries in this store.
generateCRLFromStore
  :: RevocationStore
  -> DistinguishedName
  -> TimeValue
  -> Maybe TimeValue
  -> BigInt
  -> PrivateKey
  -> SignatureAlgorithm
  -> CertificateList
generateCRLFromStore store issuer thisUp nextUp crlNum privKey sigAlg =
  let
    revokedList = allRevocations store
    cfg :: CRLBuilderConfig
    cfg =
      { issuer
      , thisUpdate: thisUp
      , nextUpdate: nextUp
      , crlNumber: crlNum
      , revokedCertificates: revokedList
      , additionalExts: []
      }
    tbs = buildTBSCertList cfg { algorithm: OID [1, 2, 840, 113549, 1, 1, 11], parameters: Nothing }
  in
    signCRL privKey tbs sigAlg

-- | How long an issued CRL stays current: nextUpdate is thisUpdate plus this many seconds (7 days).
crlValiditySeconds :: Int
crlValiditySeconds = 7 * 86400

-- | Builds and signs the CRL to publish at epoch second `nowSec`.
-- | RFC 5280 requires conforming issuers to set nextUpdate (5.1.2.5) and to use a
-- | monotonically increasing cRLNumber (5.2.3), so thisUpdate is now, nextUpdate is
-- | now + crlValiditySeconds, and the issuance second is the cRLNumber.
generateCurrentCRL
  :: RevocationStore
  -> DistinguishedName
  -> Int
  -> PrivateKey
  -> SignatureAlgorithm
  -> CertificateList
generateCurrentCRL store issuer nowSec privKey sigAlg =
  generateCRLFromStore store issuer (formatTimeValue nowSec) (Just (formatTimeValue (nowSec + crlValiditySeconds))) (BigInt.fromInt nowSec) privKey sigAlg

-- | Dispatches an OCSPRequest against the store and signs an OCSPResponse.
processOCSPRequest
  :: RevocationStore
  -> Certificate
  -> PrivateKey
  -> OCSPRequest
  -> TimeValue
  -> Maybe TimeValue
  -> OCSPResponse
processOCSPRequest store caCert privKey req now nextUp =
  let
    evalSingleReq :: RequestItem -> SingleResponse
    evalSingleReq item =
      let
        serial = item.reqCert.serialNumber
        status = case lookupRevocation store serial of
          Just revEntry ->
            CertStatusRevoked
              { revocationTime: revEntry.revocationDate
              , revocationReason: entryRevocationReason revEntry
              }
          Nothing ->
            CertStatusGood
      in
        { certId: item.reqCert
        , certStatus: status
        , thisUpdate: now
        , nextUpdate: nextUp
        , singleExtensions: []
        }

    singleResponses = map evalSingleReq req.requestList
    responderId = ResponderByName caCert.tbsCertificate.subject
    -- RFC 6960 Section 4.4.1: echo the request nonce (id-pkix-ocsp-nonce) so clients
    -- can bind the response to their request and reject replays.
    nonceExts = filter (\ext -> ext.oid == OID [ 1, 3, 6, 1, 5, 5, 7, 48, 1, 2 ]) req.requestExtensions
    basicResp = buildBasicResponse privKey responderId now singleResponses nonceExts (Just [caCert])
  in
    OCSPResponseBasic OCSPSuccessful (Just basicResp)
