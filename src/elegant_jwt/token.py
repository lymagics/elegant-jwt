import math
from abc import ABC, abstractmethod
from collections.abc import Callable

from plum import dispatch

from elegant_jwt.claims import Claims, JwtClaims
from elegant_jwt.clock import Clock, SystemClock
from elegant_jwt.overloads import Overloads
from elegant_jwt.signature import Signature


class Token(ABC):
    @abstractmethod
    def claims(self) -> Claims:
        pass

    @abstractmethod
    def expired(self) -> bool:
        pass

    @abstractmethod
    def validity(self) -> int:
        pass

    @abstractmethod
    def value(self) -> str:
        pass


class JwtToken(Token):
    @dispatch
    def __init__(self, raw: str, signature: Signature):
        self.__init__(raw, signature, SystemClock())

    @Overloads
    @dispatch
    def __init__(self, raw: str, signature: Signature, clock: Clock):
        self.raw = raw
        self.signature = signature
        self.clock = clock

    def claims(self) -> Claims:
        payload = self._payload({"verify_exp": False, "verify_nbf": False})
        if "exp" in payload and self._validity(payload) == 0:
            raise Exception("The access token has expired.")
        if "nbf" in payload and self._premature(payload):
            raise Exception("The access token is not valid before its nbf moment.")
        if "iat" in payload:
            self._moment(
                payload["iat"], "The issued-at claim is not a number.", math.trunc
            )
        return JwtClaims(payload)

    def expired(self) -> bool:
        return self.validity() == 0

    def validity(self) -> int:
        return self._validity(self._payload({"verify_exp": False, "verify_nbf": False}))

    def value(self) -> str:
        return self.raw

    def _payload(self, options: dict) -> dict:
        try:
            return self.signature.decoded(self.raw, {**options, "verify_iat": False})
        except Exception as cause:
            raise Exception("The access token is not valid.") from cause

    def _premature(self, payload: dict) -> bool:
        start = self._moment(
            payload["nbf"], "The not-before claim is not a number.", math.ceil
        )
        return start > self.clock.moment()

    def _validity(self, payload: dict) -> int:
        try:
            claim = payload["exp"]
        except KeyError as cause:
            raise Exception("The token has no expiration claim.") from cause
        expiration = self._moment(
            claim, "The expiration claim is not a number.", math.trunc
        )
        return max(0, expiration - self.clock.moment())

    def _moment(
        self, claim: object, complaint: str, rounding: Callable[[float], int]
    ) -> int:
        if type(claim) not in (int, float):
            raise Exception(complaint)
        try:
            return rounding(claim)
        except (ValueError, OverflowError) as cause:
            raise Exception(complaint) from cause


class StrictToken(Token):
    def __init__(self, origin: Token):
        self.origin = origin

    def claims(self) -> Claims:
        if self.origin.expired():
            raise Exception("The access token has expired.")
        return self.origin.claims()

    def expired(self) -> bool:
        return self.origin.expired()

    def validity(self) -> int:
        return self.origin.validity()

    def value(self) -> str:
        return self.origin.value()
