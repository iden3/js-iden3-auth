import { AtomicQueryV3PubSignalsVerifier } from '@lib/circuits/atomicV3';
import { Query } from '@lib/circuits/query';
import {
  byteEncoder,
  calculateCoreSchemaHash,
  Operators,
  parseQueryMetadata
} from '@0xpolygonid/js-sdk';
import { DocumentLoader, Path } from '@iden3/js-jsonld-merklization';

const FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MAX_VALUES = 64;

const contextUrl = 'https://example.com/test-schema.jsonld';
const credentialType = 'TestCredential';
const ldContext = {
  '@context': [
    {
      '@version': 1.1,
      '@protected': true,
      id: '@id',
      type: '@type',
      [credentialType]: {
        '@id': 'https://example.com/test-schema.jsonld#TestCredential',
        '@context': {
          '@version': 1.1,
          '@protected': true,
          id: '@id',
          type: '@type',
          xsd: 'http://www.w3.org/2001/XMLSchema#',
          countryCode: {
            '@id': 'https://example.com/vocab#countryCode',
            '@type': 'xsd:integer'
          }
        }
      }
    }
  ]
};
const documentLoader = (async () => ({
  document: ldContext,
  documentUrl: contextUrl
})) as unknown as DocumentLoader;

// Verifies public signals which match the query in everything except, possibly,
// the value array size.
const verifyQuery = async (
  operator: Operators,
  operatorName: string,
  operatorValue: number | number[] | boolean,
  proofValues: bigint[],
  valueArraySize: bigint
) => {
  const query: Query = {
    allowedIssuers: ['*'],
    context: contextUrl,
    type: credentialType,
    credentialSubject: { countryCode: { [operatorName]: operatorValue } }
  };

  const { claimPathKey } = await parseQueryMetadata(
    { fieldName: 'countryCode', operator, operatorValue },
    JSON.stringify(ldContext),
    credentialType,
    { documentLoader }
  );
  const typeId = await Path.getTypeIDFromContext(JSON.stringify(ldContext), credentialType, {
    documentLoader
  });
  const state = 2943483356559152311923412925436024635269538717812859789851139200242297094n;

  const pubSignals = [
    1n, // merklized
    23148936466334350744548790012294489365207440754509988986684797708370051073n, // userID
    state, // issuerState
    0n, // linkID
    0n, // nullifier
    0n, // operatorOutput
    1n, // proofType
    23n, // requestID
    21933750065545691586450392143787330185992517860945727248803138245838110721n, // issuerID
    1n, // isRevocationChecked
    state, // issuerClaimNonRevState
    BigInt(Math.floor(Date.now() / 1000)), // timestamp
    calculateCoreSchemaHash(byteEncoder.encode(typeId)).bigInt(),
    claimPathKey,
    0n, // slotIndex
    BigInt(operator),
    ...proofValues,
    ...new Array<bigint>(MAX_VALUES - proofValues.length).fill(0n),
    valueArraySize,
    0n, // verifierID
    0n // nullifierSessionID
  ].map(String);

  return new AtomicQueryV3PubSignalsVerifier(pubSignals).verifyQuery(query, documentLoader);
};

describe('atomicV3 value array size', () => {
  it.each([
    [Operators.EQ, '$eq', 5, [5n]],
    [Operators.IN, '$in', [5, 6], [5n, 6n]],
    [Operators.NIN, '$nin', [5, 6], [5n, 6n]],
    // a zero in the list is still a value, not padding
    [Operators.NIN, '$nin', [5, 0], [5n, 0n]],
    [Operators.BETWEEN, '$between', [5, 6], [5n, 6n]],
    [Operators.EXISTS, '$exists', false, [0n]]
  ])('accepts the size of the query (%s %s)', async (operator, name, value, proofValues) => {
    await expect(
      verifyQuery(operator, name, value, proofValues, BigInt(proofValues.length))
    ).resolves.toBeDefined();
  });

  it.each([
    ['smaller than the query', Operators.NIN, '$nin', [5, 6], 1n],
    ['smaller than the query when the last value is zero', Operators.NIN, '$nin', [5, 0], 1n],
    ['larger than the query', Operators.IN, '$in', [5, 6], 3n],
    ['zero', Operators.NIN, '$nin', [5, 6], 0n],
    ['the largest field element', Operators.NIN, '$nin', [5, 6], FIELD_PRIME - 1n]
  ])('rejects a size that is %s', async (_, operator, name, values, size) => {
    await expect(verifyQuery(operator, name, values, values.map(BigInt), size)).rejects.toThrow(
      'value array size that was used is not equal to requested in query'
    );
  });
});
