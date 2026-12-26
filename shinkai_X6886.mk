# SPDX-License-Identifier: Apache-2.0
$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit_only.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/full_base_telephony.mk)
$(call inherit-product, device/infinix/X6886/device.mk)
WITH_GMS := true
$(call inherit-product, vendor/custom/config/common_full_phone.mk)

PRODUCT_DEVICE := X6886
PRODUCT_NAME := shinkai_X6886
PRODUCT_BRAND := Infinix
PRODUCT_MODEL := X6886
PRODUCT_MANUFACTURER := INFINIX

PRODUCT_BRAND_FOR_ATTESTATION := Infinix
PRODUCT_DEVICE_FOR_ATTESTATION := Infinix-X6886
PRODUCT_MANUFACTURER_FOR_ATTESTATION := INFINIX
PRODUCT_MODEL_FOR_ATTESTATION := Infinix X6886
PRODUCT_NAME_FOR_ATTESTATION := X6886-OP

PRODUCT_GMS_CLIENTID_BASE := android-transsion

PRODUCT_BUILD_PROP_OVERRIDES += \
    BuildDesc="X6886-OP-user 16 BP2A.250605.031.A3 301650012 release-keys" \
    BuildFingerprint=Infinix/X6886-OP/Infinix-X6886:16/BP2A.250605.031.A3/301650012:user/release-keys \
    DeviceName=Infinix-X6886 \
    DeviceProduct=X6886-OP

SHINKAI_MAINTAINER := masukkan_nama
