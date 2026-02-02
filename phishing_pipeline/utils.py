import os, re
import tldextract
import numpy as np
from PIL import Image, ImageDraw
import sys, asyncio
if sys.platform.startswith("win"):
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
 

from .config import SCREENS_DIR
from .features import (
    extract_url_features,
    extract_subdomain_features,
    extract_path_features,
    entropy_features,
    ssl_features,
    get_ip_address,
)
from .visual_features import (
    capture_screenshot,
    branding_guidelines_features,
    extract_ocr_text,
    laplacian_variance,
    get_favicon_features,
)

def ensure_dirs():
    os.makedirs(SCREENS_DIR, exist_ok=True)

def extract_all_features(url, csv_file=None):
    
    ensure_dirs()

    ext = tldextract.extract(url)
    domain_full = ".".join(part for part in [ext.domain, ext.suffix] if part) or url
    screenshot_path = os.path.join(SCREENS_DIR, f"{domain_full}.png")


    target_url, capture_ok = capture_screenshot(url, screenshot_path)

    if not capture_ok:
        img = Image.new("RGB", (1280, 720), color=(255, 255, 255))
        d = ImageDraw.Draw(img)
        d.text((20, 30), f"Failed to capture: {url}", fill=(0, 0, 0))
        img.save(screenshot_path)

    url_feats       = extract_url_features(target_url)
    subdomain_feats = extract_subdomain_features(target_url)
    path_feats      = extract_path_features(target_url)
    entropy_feats   = entropy_features(target_url)
    ssl_feats       = ssl_features(target_url)
    ip_addr         = get_ip_address(target_url)

    branding_feats = {"brand_colors": [], "avg_color_diff": -1.0, "logo_hash": None, "logo_match_score": -1}
    ocr_text = ""
    lap_var = float("nan")

    try:
        branding_feats = branding_guidelines_features(screenshot_path)
    except Exception as e:
        print(f"⚠ Branding extraction failed: {e}")
    try:
        ocr_text = extract_ocr_text(screenshot_path)
    except Exception as e:
        print(f"⚠ OCR failed: {e}")
    try:
        lap_var = laplacian_variance(screenshot_path)
    except Exception as e:
        print(f"⚠ Laplacian variance failed: {e}")

    fav_feats = get_favicon_features(target_url)
    fav_feats.pop("favicon_path", None)

    all_feats = {
        "url": target_url,
        "ip_address": ip_addr,
        **url_feats,
        **subdomain_feats,
        **path_feats,
        **entropy_feats,
        **ssl_feats,
        **branding_feats,
        **fav_feats,
        "ocr_text": ocr_text,
        "laplacian_variance": lap_var
    }

    return all_feats, screenshot_path

async def extract_all_features_async(url, executor=None):
    """
    Async version of extract_all_features.
    Uses async playwright for screenshots, and runs blocking code in executor.
    """
    ensure_dirs()

    ext = tldextract.extract(url)
    domain_full = ".".join(part for part in [ext.domain, ext.suffix] if part) or url
    screenshot_path = os.path.join(SCREENS_DIR, f"{domain_full}.png")

    # 1. Async Screenshot
    # 1. Async Screenshot + Favicon
    from .visual_features import capture_screenshot_and_favicon_async
    target_url, capture_ok, fav_url_from_browser = await capture_screenshot_and_favicon_async(url, screenshot_path)

    if not capture_ok:
        # We can do the PIL fallback in a thread if we want, but it's fast enough here
        img = Image.new("RGB", (1280, 720), color=(255, 255, 255))
        d = ImageDraw.Draw(img)
        d.text((20, 30), f"Failed to capture: {url}", fill=(0, 0, 0))
        img.save(screenshot_path)

    # 2. Run CPU-bound extraction in a separate thread (executor)
    loop = asyncio.get_running_loop()
    
    def _cpu_bound_tasks():
        # Fast regex features
        u_feats = extract_url_features(target_url)
        s_feats = extract_subdomain_features(target_url)
        p_feats = extract_path_features(target_url)
        e_feats = entropy_features(target_url)
        
        # Blocking network features (SSL, IP)
        # Note: We could make these async too, but threading is fine for now
        ss_feats = ssl_features(target_url)
        ip_addr  = get_ip_address(target_url)
        
        # Heavy Image features
        b_feats = {"brand_colors": [], "avg_color_diff": -1.0, "logo_hash": None, "logo_match_score": -1}
        ocr_txt = ""
        lap_v = float("nan")

        try:
            b_feats = branding_guidelines_features(screenshot_path)
        except Exception as e:
            print(f"⚠ Branding extraction failed: {e}")
        try:
            ocr_txt = extract_ocr_text(screenshot_path)
        except Exception as e:
            print(f"⚠ OCR failed: {e}")
        try:
            lap_v = laplacian_variance(screenshot_path)
        except Exception as e:
            print(f"⚠ Laplacian variance failed: {e}")
            
        # Pass the known favicon URL we found (if any)
        f_feats = get_favicon_features(target_url, known_favicon_url=fav_url_from_browser)
        f_feats.pop("favicon_path", None)
        
        return {
            "url": target_url,
            "ip_address": ip_addr,
            **u_feats,
            **s_feats,
            **p_feats,
            **e_feats,
            **ss_feats,
            **b_feats,
            **f_feats,
            "ocr_text": ocr_txt,
            "laplacian_variance": lap_v
        }

    # Run blocking tasks in thread pool
    all_feats = await loop.run_in_executor(executor, _cpu_bound_tasks)
    
    return all_feats, screenshot_path
