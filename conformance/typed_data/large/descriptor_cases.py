"""Canonical and malformed EntrypointValueTypeV1 descriptors for the text host."""
import random
import struct
from scalar_cases import field, leaf, schema, row, compact

UNIT = struct.pack('<I', 6)
OPTION = struct.pack('<I', 2)
RESULT = struct.pack('<I', 3)


def text(s):
    return field(s.encode() if isinstance(s, str) else s)


def vector(items):
    return struct.pack('<Q', len(items)) + b''.join(field(x) for x in items)


def node(tag, value):
    return struct.pack('<I', tag) + field(value)


def product(name, fields):
    return node(0, field(text(name)) + field(vector([text(k) for k in fields])))


def tuple_(n):
    return node(1, struct.pack('<H', n))


def list_(capacity):
    return node(4, field(bytes([capacity])))


def nominal(tag, identity, variants):
    encoded = [field(text(name)) + field(struct.pack('<I', code)) for name, code in variants]
    return node(tag, field(text(identity)) + field(vector(encoded)))


def cursor(nodes):
    return node(8, field(vector(nodes)))


def view_specs():
    return (
        ('AccountView', ('id', 'metadata'), (leaf(7), leaf(5))),
        ('AssetView', ('id', 'amount'), (leaf(9), leaf(2))),
        ('AssetDefinitionView', ('id', 'name', 'description','owned_by','total_quantity',
                                 'numeric_scale','metadata'),
         (leaf(8), leaf(4), OPTION, leaf(4), leaf(7), leaf(2), OPTION, leaf(0), leaf(5))),
        ('DomainView', ('id','owned_by','metadata'), (leaf(10), leaf(7), leaf(5))),
        ('NftView', ('id','owned_by','content'), (leaf(11), leaf(7), leaf(5))),
        ('AssetUidHoldingQuote', ('asset_definition_id','account_id','policy_revision',
                                  'beneficial_holdings','holding_limit','required_overflow'),
         (leaf(8), leaf(7), leaf(0), leaf(2), OPTION, leaf(2), leaf(2))),
    )


def graphs():
    for name in ('A::B','pkg/a-b@r.1::Unit::Thing', 'local::'+'af'*32+'::U::S',
                 'local::'+'Af'*32+'::U::S', 'A@1@2::U::S', '.pkg::U::S',
                 'pkg/@r::U::S', 'pkg@r/x::U::S', '::B', 'A::', 'root::Json',
                 'kotodama::Fake', 'kotodama::A::B', 'A::__kotodama_link_X', 'A::Amount',
                 'A::u64', 'A::enum', 'A::é', 'A::B::C::D', 'x'*1022+'::Y'):
        yield [product(name, [])]
    for fields in ([], ['a'],['_a','B2'], ['a','a'], ['A','a'], ['0A'], ['Amount'],['break'],
                   ['AccountId'],['StatePage'], ['日本'], ['a', 'price'], ['p']*300):
        yield [product('Unit::Point', fields)] + [UNIT]*len(fields)
    for tag in (7,9):
        for identity in ('X',':','::I@7', '非-abc9', 'A_1::é', '', '🚀', 'x\x00',
                         'ABC__kotodama_link_1','a'*1024,'a'*1025):
            yield [nominal(tag, identity, [('Good',1)])]
        for variants in ([], [('a',0)],[('one',1),('two',1)],[('one',2),('two',1)],
                         [('X',1),('X',2)],[('a',1),('A',2)],[('Amount',2)],
                         [('日本',1),('あ_2',2),('₀',3)], [('名前',1),('A²',2)],
                         [('á',1)],[('_á',1)],[('é2',0xffffffff)],[('٣name',9)],
                         [('a',1),('b',0xffffffff)],[('a',1),('a\u200b',2)],
                         [(str(i)+'a',i+1) for i in range(256)],
                         [('a'+str(i),i+1) for i in range(256)],
                         [('a'+str(i),i+1) for i in range(257)]):
            yield [nominal(tag, 'root/Unit@2::Choice', variants)]
    keys = ([leaf(0)], [tuple_(2), leaf(4), leaf(6)], [tuple_(2),tuple_(2),leaf(1),leaf(2),leaf(8)])
    for key in (*keys, [], [leaf(5)], [leaf(14)], [UNIT], [OPTION,leaf(0)], [tuple_(1),leaf(7)],
                [leaf(0),leaf(1)], [cursor([leaf(0)])]):
        yield [cursor(key)]
    for n in (253, 254, 255):
        yield [OPTION]*n + [cursor([leaf(0)])]
        yield [OPTION]*n + [cursor([tuple_(2),leaf(0),leaf(1)])]
    for view_name, fields, shape in view_specs():
        root = product('kotodama::'+view_name,fields)
        good = [root, *shape]
        yield good
        yield [OPTION, *good]
        yield [product('kotodama::'+view_name,list(fields[:-1])+['wrong']),*shape]
        if len(fields)>1:
            yield [product('kotodama::'+view_name,tuple(reversed(fields))),*shape]
        for i in range(len(shape)):
            yield [root, *shape[:i], UNIT, *shape[i+1:]]
        page = product('kotodama::QueryPage',['items','next_offset'])
        yield [page, list_(64), *good, OPTION, leaf(0)]
        yield [page, list_(63), *good, OPTION, leaf(0)]
        yield [page, list_(64), *good, OPTION, leaf(1)]
    page = product('kotodama::StatePage',['items','next'])
    for key in keys:
        for value in ([leaf(5)], [RESULT,UNIT,UNIT], [product('Mod::Item', ['code']), leaf(7)]):
            for capacity in (1, 64, 65):
                yield [page, list_(capacity), tuple_(2), *key, *value, OPTION, cursor(key)]
            yield [page, list_(64), tuple_(2), *key, *value, OPTION, cursor([leaf(13)])]
    rng = random.Random(0x10053)
    samples = [
        [product('Root::R',['x']), leaf(4)],
        [nominal(9,'Root::Err',[('Bad',1),('小',2)])],
        [cursor([tuple_(2),leaf(0),leaf(3)])],
    ]
    for source in samples:
        for i in range(len(source[0])):
            for mask in (1, 128):
                damaged = bytearray(source[0])
                damaged[i] ^= mask
                yield [damaged, *source[1:]]
    for _ in range(128):
        values = rng.choice(samples)
        yield [tuple_(2), *values, *rng.choice(samples)]


def fixtures():
    seen = set()
    for nodes in graphs():
        contents = schema(nodes)
        if contents in seen:
            continue
        seen.add(contents)
        yield row(contents, 1)
