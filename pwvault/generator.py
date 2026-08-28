"""Password and passphrase generation using the `secrets` CSPRNG."""

from __future__ import annotations

import math
import secrets
import string

AMBIGUOUS = set("Il1O0o`'\"|")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


def generate_password(
    length: int = 20,
    *,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Random password guaranteed to contain at least one of each enabled class."""
    classes = []
    if lower:
        classes.append(string.ascii_lowercase)
    if upper:
        classes.append(string.ascii_uppercase)
    if digits:
        classes.append(string.digits)
    if symbols:
        classes.append(SYMBOLS)
    if not classes:
        raise ValueError("at least one character class must be enabled")
    if exclude_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
    if length < len(classes):
        raise ValueError(f"length {length} is too short for {len(classes)} character classes")

    alphabet = "".join(classes)
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(ch in cls for ch in candidate) for cls in classes):
            return candidate


def generate_passphrase(
    words: int = 7,
    *,
    separator: str = "-",
    capitalize: bool = False,
    add_digit: bool = False,
) -> str:
    """Diceware-style passphrase from the built-in wordlist."""
    if words < 1:
        raise ValueError("need at least one word")
    picks = [secrets.choice(WORDLIST) for _ in range(words)]
    if capitalize:
        picks = [w.capitalize() for w in picks]
    if add_digit:
        picks.append(str(secrets.randbelow(10)))
    return separator.join(picks)


def password_entropy_bits(length: int, alphabet_size: int) -> float:
    return length * math.log2(alphabet_size)


def passphrase_entropy_bits(words: int) -> float:
    return words * math.log2(len(WORDLIST))


# A compact, curated wordlist (short, common, distinct words). At 300+ words
# each pick contributes ~8.2 bits, so the default 7-word passphrase carries
# ~57 bits — comparable to a 12-char random alphanumeric password, but far
# easier to type and remember. Use more words for higher-value secrets.
WORDLIST = (
    "acorn", "actor", "alarm", "amber", "anchor", "anthem", "apple",
    "april", "arrow", "atlas", "august", "autumn", "badge", "bagel",
    "bamboo", "banjo", "barrel", "basil", "basket", "beacon", "berry",
    "bishop", "blanket", "blossom", "bolt", "bonfire", "bottle", "breeze",
    "brick", "bridge", "bronze", "brook", "bucket", "butter", "button",
    "cabin", "cactus", "camel", "candle", "canoe", "canyon", "carbon",
    "cargo", "carpet", "castle", "cedar", "cellar", "chalk", "cherry",
    "chess", "cider", "cinema", "circle", "citrus", "clover", "cobalt",
    "coconut", "comet", "copper", "coral", "cotton", "cougar", "crayon",
    "cricket", "crystal", "curtain", "daisy", "dancer", "deputy", "desert",
    "diesel", "dolphin", "domino", "donkey", "dragon", "drum", "dune",
    "dusk", "eagle", "easel", "echo", "eclipse", "ember", "emerald",
    "engine", "falcon", "fabric", "feather", "fern", "fiddle", "field",
    "finch", "flame", "flute", "forest", "fossil", "frost", "fudge",
    "galaxy", "garden", "garlic", "gecko", "giant", "ginger", "glacier",
    "goblet", "granite", "grape", "gravel", "guitar", "hammer", "hamster",
    "harbor", "harvest", "hazel", "helmet", "herald", "hickory", "hollow",
    "honey", "horizon", "hornet", "humble", "husky", "igloo", "indigo",
    "iris", "iron", "island", "ivory", "ivy", "jacket", "jaguar",
    "jasmine", "jelly", "jigsaw", "journal", "jungle", "juniper", "kayak",
    "kernel", "kettle", "kiwi", "knight", "koala", "ladder", "lagoon",
    "lantern", "laurel", "lemon", "lentil", "lilac", "lily", "lizard",
    "llama", "lobster", "locket", "lotus", "lunar", "magnet", "mango",
    "maple", "marble", "marina", "meadow", "melon", "mesa", "meteor",
    "mint", "mirror", "monsoon", "morning", "mosaic", "moss", "mustard",
    "myth", "napkin", "nectar", "needle", "nickel", "night", "noble",
    "nomad", "north", "nugget", "nutmeg", "oasis", "ocean", "olive",
    "onion", "opal", "orange", "orbit", "orchard", "otter", "owl",
    "oxygen", "paddle", "pagoda", "palace", "panda", "pantry", "papaya",
    "parade", "parrot", "peach", "pebble", "pelican", "pepper", "piano",
    "pickle", "pigeon", "pilot", "pine", "pixel", "planet", "plaza",
    "plum", "pocket", "polar", "pond", "poppy", "portal", "prairie",
    "pretzel", "prism", "pumpkin", "puzzle", "quartz", "quill", "quilt",
    "rabbit", "raccoon", "radar", "radish", "rainbow", "raisin", "ranch",
    "raven", "reef", "ribbon", "ridge", "river", "rocket", "rooster",
    "rose", "ruby", "rustic", "saddle", "saffron", "sage", "salmon",
    "sandal", "satchel", "saturn", "scarlet", "scooter", "sesame", "shadow",
    "shell", "sierra", "silver", "sketch", "sled", "slope", "socket",
    "sonnet", "sparrow", "sphinx", "spice", "spiral", "spruce", "squash",
    "stable", "stone", "storm", "summit", "sunset", "syrup", "tablet",
    "taffy", "tango", "teapot", "temple", "thistle", "thunder", "tiger",
    "timber", "toffee", "topaz", "torch", "toucan", "trail", "trellis",
    "tulip", "tundra", "tunnel", "turnip", "turtle", "twig", "unicorn",
    "urchin", "valley", "vanilla", "velvet", "violet", "violin", "vista",
    "volcano", "voyage", "waffle", "wagon", "walnut", "walrus", "warden",
    "weasel", "whale", "wheat", "willow", "window", "winter", "wisdom",
    "wolf", "wonder", "wren", "yarn", "yellow", "yogurt", "yonder",
    "zebra", "zenith", "zephyr", "zigzag", "zinc", "zipper",
)
