from hamcrest import assert_that, calling, equal_to, raises
from hypothesis import given
from hypothesis import strategies as st

from elegant_jwt import JwtToken
from tests.fakes import FakeClock, FakeSignature


def test_hands_keyword_clock_to_token_built_from_positional_raw():
    assert_that(
        JwtToken(
            "mi.x.ed",
            clock=FakeClock(3001),
            signature=FakeSignature("mi.x.ed", {"exp": 3333}),
        ).validity(),
        equal_to(332),
        "Overloads must hand a keyword clock to a token whose raw value is positional",
    )


@given(st.text())
def test_builds_the_same_value_by_keyword_as_by_position(raw):
    assert_that(
        JwtToken(raw=raw, signature=FakeSignature(raw, {})).value(),
        equal_to(JwtToken(raw, FakeSignature(raw, {})).value()),
        "Overloads must build the same object from keywords as from positions",
    )


def test_refuses_an_unknown_keyword_in_human_words():
    assert_that(
        calling(JwtToken).with_args(raw="ty.p.o", sigature=FakeSignature("ty.p.o", {})),
        raises(Exception, "^JwtToken does not accept this set of arguments\\.$"),
        "Overloads must refuse a misspelled keyword with a plain human message",
    )


def test_refuses_arguments_of_wrong_types_in_human_words():
    assert_that(
        calling(JwtToken).with_args(raw=1984, signature=FakeSignature("19.8.4", {})),
        raises(Exception, "^JwtToken does not accept arguments of these types\\.$"),
        "Overloads must refuse arguments of wrong types with a plain human message",
    )
