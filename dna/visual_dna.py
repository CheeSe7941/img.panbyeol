"""Visual DNA [1-3-2]: Perceptual Hash와 크기·모드 특징. 시각적 유사 후보 검색에 쓴다."""
import config


def compute(im) -> dict:
    dna = {"width": im.size[0], "height": im.size[1], "mode": im.mode, "phash": None, "dhash": None}
    if config.ENABLE_PHASH:
        import imagehash
        rgb = im.convert("RGBA").convert("RGB") if im.mode == "P" else im.convert("RGB")
        dna["phash"] = str(imagehash.phash(rgb))
        dna["dhash"] = str(imagehash.dhash(rgb))
    return dna
