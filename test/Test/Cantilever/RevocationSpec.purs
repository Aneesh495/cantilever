-- | Module: Test.Cantilever.RevocationSpec
-- | Description: Unit tests for the RFC 5280 CRL encoder and the server's CRL endpoints.

module Test.Cantilever.RevocationSpec
  ( runRevocationTests
  ) where

import Prelude

import Cantilever.Core.ASN1.DER (decodeDER)
import Cantilever.Core.ASN1.Types (ASN1(..), ASN1Value(..))
import Cantilever.Core.Crypto.BigInt as BigInt
import Cantilever.Core.Crypto.Key (KeyAlgorithm(..), generateKeyPair)
import Cantilever.Core.Crypto.Signature (SignatureAlgorithm(..))
import Cantilever.Core.Revocation.CRL (encodeCRLToDER, verifyCRLSignature)
import Cantilever.Core.Revocation.Store (emptyRevocationStore, generateCRLFromStore, recordRevocation)
import Cantilever.Core.Revocation.Types (CRLReason(..))
import Cantilever.Core.X509.Name (DistinguishedName(..), commonName)
import Cantilever.Core.X509.Validity (formatTimeValue, nowEpochSeconds, parseTimeString)
import Cantilever.Server.Router (dispatchRequest, initServerState)
import Data.Array (index, length, mapMaybe)
import Data.Maybe (Maybe(..), isJust)
import Effect (Effect)
import Test.Cantilever.TestRunner (assert, assertEq, runTestSuite)

runRevocationTests :: Effect Unit
runRevocationTests = runTestSuite "RFC 5280 CRL Encoding" do
  testCrlExtensionsAndEntries
  testServerCrlThisUpdate

-- | Elements of the TBSCertList inside a DER-encoded CertificateList.
tbsItems :: Array Int -> Array ASN1
tbsItems der = case decodeDER der of
  Just { element: ASN1 _ (ASN1Sequence [ ASN1 _ (ASN1Sequence items), _, _ ]) } -> items
  _ -> []

-- | Extension OIDs (as arcs) found in a SEQUENCE OF Extension.
extensionOids :: ASN1 -> Array (Array Int)
extensionOids = case _ of
  ASN1 _ (ASN1Sequence exts) -> mapMaybe extOid exts
  _ -> []
  where
  extOid = case _ of
    ASN1 _ (ASN1Sequence xs) -> case index xs 0 of
      Just (ASN1 _ (ASN1OID arcs)) -> Just arcs
      _ -> Nothing
    _ -> Nothing

-- | The UTCTime/GeneralizedTime string of an ASN.1 time element.
timeString :: Maybe ASN1 -> Maybe String
timeString = case _ of
  Just (ASN1 _ (ASN1UTCTime s)) -> Just s
  Just (ASN1 _ (ASN1GeneralizedTime s)) -> Just s
  _ -> Nothing

testCrlExtensionsAndEntries :: Effect Unit
testCrlExtensionsAndEntries = do
  keys <- generateKeyPair RSA2048
  let now = formatTimeValue 1735689600
      store = recordRevocation emptyRevocationStore (BigInt.fromInt 4242) now KeyCompromise
      crl = generateCRLFromStore store (DistinguishedName [ commonName "Test CA" ]) now Nothing (BigInt.fromInt 7) keys.privateKey RsaSha256
      items = tbsItems (encodeCRLToDER crl)

  assertEq "TBSCertList has version, alg, issuer, thisUpdate, revoked, extensions" 6 (length items)
  assertEq "thisUpdate is an RFC 5280 UTCTime" (Just "250101000000Z") (timeString (index items 3))

  -- crlExtensions: [0] EXPLICIT SEQUENCE OF Extension, first one is cRLNumber 2.5.29.20
  let crlExtOids = case index items 5 of
        Just (ASN1 _ (ASN1ContextExplicit 0 exts)) -> extensionOids exts
        _ -> []
  assertEq "cRLNumber extension uses OID 2.5.29.20" [ [ 2, 5, 29, 20 ] ] crlExtOids

  -- revokedCertificates: the entry carries serial, revocationDate and its reasonCode extension
  let entry = case index items 4 of
        Just (ASN1 _ (ASN1Sequence [ ASN1 _ (ASN1Sequence e) ])) -> e
        _ -> []
  assertEq "Revoked entry has serial, date and crlEntryExtensions" 3 (length entry)
  assert "Revoked entry serial is 4242"
    (case index entry 0 of
      Just (ASN1 _ (ASN1Integer n)) -> n == BigInt.fromInt 4242
      _ -> false)
  assertEq "reasonCode entry extension uses OID 2.5.29.21" [ [ 2, 5, 29, 21 ] ] (maybe' extensionOids (index entry 2))

  assert "CRL signature verifies with the issuing key" (verifyCRLSignature keys.publicKey crl)
  where
  maybe' f = case _ of
    Just x -> f x
    Nothing -> []

testServerCrlThisUpdate :: Effect Unit
testServerCrlThisUpdate = do
  state <- initServerState
  before <- nowEpochSeconds
  res <- dispatchRequest state { method: "GET", url: "/crl/intermediate.crl", headers: [], bodyText: "", bodyBytes: [] }
  after <- nowEpochSeconds
  assertEq "GET /crl/intermediate.crl returns 200" 200 res.response.statusCode
  let thisUpdate = timeString (index (tbsItems res.response.bodyBytes) 3) >>= parseTimeString
  assert "Served CRL thisUpdate is a parseable ASN.1 time" (isJust thisUpdate)
  assert "Served CRL thisUpdate is the current time"
    (case thisUpdate of
      Just tv -> tv.epochSeconds >= before - 1 && tv.epochSeconds <= after + 1
      Nothing -> false)
