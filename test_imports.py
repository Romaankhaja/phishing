print("Importing standard libs...")
import sys, asyncio, re, os, socket, logging
print("Standard libs ok")

print("Importing pandas...")
import pandas as pd
print("pandas ok")

print("Importing tldextract...")
import tldextract
print("tldextract ok")

print("Importing cv2...")
import cv2
print("cv2 ok")

print("Importing imagehash...")
import imagehash
print("imagehash ok")

print("Importing PIL...")
from PIL import Image
print("PIL ok")

print("Importing config...")
try:
    from phishing_pipeline import config
    print("config ok")
except ImportError:
    print("config skip (not in pkg)")

print("Importing utils...")
# This might trigger visual_features -> easyocr
from phishing_pipeline import utils
print("utils ok")

print("Done")
