from collections.abc import Callable
from inspect import signature
from types import MethodType

from plum import Function, NotFoundLookupError


class Overloads:
    def __init__(self, function: Function):
        self.function = function

    def __get__(self, instance: object, owner: type) -> object:
        return self if instance is None else MethodType(self, instance)

    def __call__(self, instance: object, *args: object, **kw: object) -> object:
        positions = self._positions(
            [method.implementation for method in self.function.methods],
            instance,
            args,
            kw,
        )
        try:
            return self.function(*positions)
        except NotFoundLookupError as cause:
            raise Exception(
                f"{type(instance).__name__} does not accept arguments of these types."
            ) from cause

    def _positions(
        self, implementations: list[Callable], instance: object, args: tuple, kw: dict
    ) -> tuple:
        try:
            positions = signature(implementations[0]).bind(instance, *args, **kw).args
        except TypeError as cause:
            if len(implementations) == 1:
                raise Exception(
                    f"{type(instance).__name__} does not accept this set of arguments."
                ) from cause
            positions = self._positions(implementations[1:], instance, args, kw)
        return positions
