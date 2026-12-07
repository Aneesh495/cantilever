-- | Module: Test.Cantilever.OCSPSpec
-- | Description: Unit tests for RFC 6960 OCSP request parsing and response encoding.

module Test.Cantilever.OCSPSpec
  ( runOCSPTests
  ) where

import Prelude

import Cantilever.Core.ASN1.DER (decodeDER, encodeDER)
import Cantilever.Core.ASN1.Types (ASN1(..), ASN1Value(..), TagForm(..), makeContextTag, makeUniversalTag)
import Cantilever.Core.Crypto.BigInt as BigInt
import Cantilever.Core.Revocation.OCSP (encodeOCSPResponseDER, parseOCSPRequestDER)
import Cantilever.Core.Revocation.Store (emptyRevocationStore, processOCSPRequest, recordRevocation)
import Cantilever.Core.Revocation.Types (CRLReason(..), OCSPResponse(..))
import Cantilever.Core.X509.Validity (formatTimeValue)
import Cantilever.Server.Router (initServerState)
import Data.Array (any, drop, index, length, range, replicate, take)
import Data.Either (Either(..))
import Data.Maybe (Maybe(..))
import Effect (Effect)
import Test.Cantilever.TestRunner (assert, assertEq, runTestSuite)

runOCSPTests :: Effect Unit
runOCSPTests = runTestSuite "RFC 6960 OCSP Responder" do
  testParseStandardRequest
  testResponseTimesAndStatus
  testRevokedReasonSurvivesEncoding
  testNonceEchoed

sq :: Array ASN1 -> ASN1
sq xs = ASN1 (makeUniversalTag 16 Constructed) (ASN1Sequence xs)

-- | OCSPRequest DER as RFC 6960 clients (e.g. openssl ocsp) send it:
-- | OCSPRequest { TBSRequest { [version], requestList { Request { CertID } }, [2] nonce } }
standardRequest :: Boolean -> Int -> Array Int
standardRequest withVersion serial =
  let
    algId = sq [ ASN1 (makeUniversalTag 6 Primitive) (ASN1OID [ 1, 3, 14, 3, 2, 26 ]), ASN1 (makeUniversalTag 5 Primitive) ASN1Null ]
    certId = sq
      [ algId
      , ASN1 (makeUniversalTag 4 Primitive) (ASN1OctetString (replicate 20 0x11))
      , ASN1 (makeUniversalTag 4 Primitive) (ASN1OctetString (replicate 20 0x22))
      , ASN1 (makeUniversalTag 2 Primitive) (ASN1Integer (BigInt.fromInt serial))
      ]
    requestList = sq [ sq [ certId ] ]
    nonce = sq [ ASN1 (makeUniversalTag 6 Primitive) (ASN1OID [ 1, 3, 6, 1, 5, 5, 7, 48, 1, 2 ]), ASN1 (makeUniversalTag 4 Primitive) (ASN1OctetString [ 4, 2, 0xAB, 0xCD ]) ]
    exts = ASN1 (makeContextTag 2 Constructed) (ASN1ContextExplicit 2 (sq [ nonce ]))
    version = ASN1 (makeContextTag 0 Constructed) (ASN1ContextExplicit 0 (ASN1 (makeUniversalTag 2 Primitive) (ASN1Integer (BigInt.fromInt 0))))
    tbs = sq ((if withVersion then [ version ] else []) <> [ requestList, exts ])
  in
    encodeDER (sq [ tbs ])

testParseStandardRequest :: Effect Unit
testParseStandardRequest = do
  case parseOCSPRequestDER (standardRequest false 4242) of
    Right req -> do
      assertEq "Request with nonce yields one CertID" 1 (length req.requestList)
      assert "Parsed CertID serial is 4242" (map _.reqCert.serialNumber (index req.requestList 0) == Just (BigInt.fromInt 4242))
    Left err -> assert ("Standard OCSP request parses: " <> err) false
  case parseOCSPRequestDER (standardRequest true 7) of
    Right req -> assertEq "Request with explicit version yields one CertID" 1 (length req.requestList)
    Left err -> assert ("Versioned OCSP request parses: " <> err) false

-- | Fields of the ResponseData inside an encoded OCSPResponse.
responseData :: Array Int -> Array ASN1
responseData der = case decodeDER der of
  Just { element: ASN1 _ (ASN1Sequence [ _, ASN1 _ (ASN1ContextExplicit 0 (ASN1 _ (ASN1Sequence [ _, ASN1 _ (ASN1OctetString basicDer) ]))) ]) } ->
    case decodeDER basicDer of
      Just { element: ASN1 _ (ASN1Sequence [ ASN1 _ (ASN1Sequence items), _, _ ]) } -> items
      Just { element: ASN1 _ (ASN1Sequence [ ASN1 _ (ASN1Sequence items), _, _, _ ]) } -> items
      _ -> []
  _ -> []

generalizedTime :: Maybe ASN1 -> Maybe String
generalizedTime = case _ of
  Just (ASN1 _ (ASN1GeneralizedTime s)) -> Just s
  _ -> Nothing

testResponseTimesAndStatus :: Effect Unit
testResponseTimesAndStatus = do
  state <- initServerState
  let store = recordRevocation emptyRevocationStore (BigInt.fromInt 4242) (formatTimeValue 1765000000) KeyCompromise
      now = formatTimeValue 1765100000
  case parseOCSPRequestDER (standardRequest false 4242) of
    Left err -> assert ("Standard OCSP request parses: " <> err) false
    Right req -> do
      let caCert = state.chain.intermediateCA.certificate
          resp = processOCSPRequest store caCert state.chain.intermediateCA.keyPair.privateKey req now Nothing
          items = responseData (encodeOCSPResponseDER resp)
      assertEq "producedAt is GeneralizedTime YYYYMMDDHHMMSSZ" (Just "20251207093320Z") (generalizedTime (index items 1))
      let singles = case index items 2 of
            Just (ASN1 _ (ASN1Sequence xs)) -> xs
            _ -> []
      assertEq "Response carries one SingleResponse" 1 (length singles)
      let single = case index singles 0 of
            Just (ASN1 _ (ASN1Sequence xs)) -> xs
            _ -> []
      assertEq "thisUpdate is GeneralizedTime" (Just "20251207093320Z") (generalizedTime (index single 2))
      let revTime = case index single 1 of
            Just (ASN1 _ (ASN1ContextImplicit 1 bytes)) -> case decodeDER bytes of
              Just { element } -> generalizedTime (Just element)
              Nothing -> Nothing
            Just (ASN1 _ (ASN1ContextExplicit 1 el)) -> generalizedTime (Just el)
            _ -> Nothing
      assertEq "revocationTime is GeneralizedTime" (Just "20251206054640Z") revTime

-- | The OCTET STRING payload (BasicOCSPResponse DER) of an encoded OCSPResponse.
basicResponseDer :: Array Int -> Array Int
basicResponseDer der = case decodeDER der of
  Just { element: ASN1 _ (ASN1Sequence [ _, ASN1 _ (ASN1ContextExplicit 0 (ASN1 _ (ASN1Sequence [ _, ASN1 _ (ASN1OctetString basicDer) ]))) ]) } -> basicDer
  _ -> []

containsBytes :: Array Int -> Array Int -> Boolean
containsBytes needle hay =
  any (\i -> take (length needle) (drop i hay) == needle) (range 0 (length hay - length needle))

-- | A revoked response must carry the stored CRLReason ([0] EXPLICIT ENUMERATED keyCompromise(1)),
-- | and the emitted ResponseData must be exactly the bytes that were signed.
testRevokedReasonSurvivesEncoding :: Effect Unit
testRevokedReasonSurvivesEncoding = do
  state <- initServerState
  let store = recordRevocation emptyRevocationStore (BigInt.fromInt 4242) (formatTimeValue 1765000000) KeyCompromise
      now = formatTimeValue 1765100000
      reasonBytes = [ 0xA0, 0x03, 0x0A, 0x01, 0x01 ]
  case parseOCSPRequestDER (standardRequest false 4242) of
    Left err -> assert ("Standard OCSP request parses: " <> err) false
    Right req -> do
      let resp = processOCSPRequest store state.chain.intermediateCA.certificate state.chain.intermediateCA.keyPair.privateKey req now Nothing
          basicDer = basicResponseDer (encodeOCSPResponseDER resp)
      case resp of
        OCSPResponseBasic _ (Just basic) -> do
          let signed = basic.tbsResponseData.rawDer
          assert "Signed ResponseData carries revocationReason keyCompromise" (containsBytes reasonBytes signed)
          assert "Encoded BasicOCSPResponse embeds the signed ResponseData verbatim" (containsBytes signed basicDer)
        _ -> assert "Revoked lookup yields a BasicOCSPResponse" false

-- | RFC 6960 Section 4.4.1: the request nonce must come back in responseExtensions.
testNonceEchoed :: Effect Unit
testNonceEchoed = do
  state <- initServerState
  let nonceExtDer = encodeDER (sq [ ASN1 (makeUniversalTag 6 Primitive) (ASN1OID [ 1, 3, 6, 1, 5, 5, 7, 48, 1, 2 ]), ASN1 (makeUniversalTag 4 Primitive) (ASN1OctetString [ 4, 2, 0xAB, 0xCD ]) ])
  case parseOCSPRequestDER (standardRequest false 99) of
    Left err -> assert ("Standard OCSP request parses: " <> err) false
    Right req -> do
      assertEq "Request nonce extension is parsed" 1 (length req.requestExtensions)
      let resp = processOCSPRequest emptyRevocationStore state.chain.intermediateCA.certificate state.chain.intermediateCA.keyPair.privateKey req (formatTimeValue 1765100000) Nothing
      case resp of
        OCSPResponseBasic _ (Just basic) -> do
          assertEq "Response carries one extension" 1 (length basic.tbsResponseData.responseExtensions)
          assert "Signed ResponseData echoes the request nonce" (containsBytes nonceExtDer basic.tbsResponseData.rawDer)
          assert "Encoded response carries the nonce" (containsBytes nonceExtDer (encodeOCSPResponseDER resp))
        _ -> assert "Lookup yields a BasicOCSPResponse" false
  case parseOCSPRequestDER (standardRequest true 7) of
    Right req -> assertEq "Versioned request also yields its nonce extension" 1 (length req.requestExtensions)
    Left err -> assert ("Versioned OCSP request parses: " <> err) false
