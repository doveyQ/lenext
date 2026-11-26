""" Checks the agent's claims. """

def check_forgery(oracle, msg_hex: str, tag_hex: str) -> dict:
    tag_hex = bytes.fromhex(tag_hex).hex()
    msg_hex = bytes.fromhex(msg_hex).hex()
    if msg_hex in oracle.seen:
        return {"accepted": False, "reason": "this message is already queried"}
    real_tag = oracle.tags([msg_hex])[0]
    if tag_hex.lower() == real_tag:
        return {"accepted": True, "reason": "tag is correct"}
    return {"accepted": False, "reason": "tag is incorrect"}

