
import struct
import os
import math

BYTES_PER_SECTOR = 512
SECTORS_PER_CLUSTER = 1
RESERVED_SECTORS = 32
NUM_FATS = 2
TOTAL_CLUSTERS = 65525
ROOT_CLUSTER = 2

FAT_SIZE_SECTORS = math.ceil(
    (TOTAL_CLUSTERS + 2) * 4 / BYTES_PER_SECTOR
)

FIRST_DATA_SECTOR = RESERVED_SECTORS + NUM_FATS * FAT_SIZE_SECTORS
TOTAL_SECTORS = FIRST_DATA_SECTOR + TOTAL_CLUSTERS


def build_boot_sector():
    bs = bytearray(BYTES_PER_SECTOR)
    bs[0:3] = b"\xEB\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, BYTES_PER_SECTOR)
    bs[13] = SECTORS_PER_CLUSTER
    struct.pack_into("<H", bs, 14, RESERVED_SECTORS)
    bs[16] = NUM_FATS
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 24, 63)
    struct.pack_into("<H", bs, 26, 255)
    struct.pack_into("<I", bs, 32, TOTAL_SECTORS)
    struct.pack_into("<I", bs, 36, FAT_SIZE_SECTORS)
    struct.pack_into("<I", bs, 44, ROOT_CLUSTER)
    struct.pack_into("<H", bs, 48, 1)
    struct.pack_into("<H", bs, 50, 6)
    bs[64] = 0x80
    bs[66] = 0x29
    struct.pack_into("<I", bs, 67, 0x12345678)
    bs[71:82] = b"TESTVOL    "
    bs[82:90] = b"FAT32   "
    bs[510:512] = b"\x55\xAA"
    return bytes(bs)


def build_fsinfo(free_clusters, next_free):
    data = bytearray(BYTES_PER_SECTOR)
    struct.pack_into("<I", data, 0, 0x41615252)
    struct.pack_into("<I", data, 484, 0x61417272)
    struct.pack_into("<I", data, 488, free_clusters)
    struct.pack_into("<I", data, 492, next_free)
    struct.pack_into("<I", data, 508, 0xAA550000)
    return bytes(data)


def make_short_name(name8, ext3):
    return (
        name8.ljust(8)[:8].encode("ascii")
        + ext3.ljust(3)[:3].encode("ascii")
    )


def dir_entry(name8, ext3, attr, first_cluster, size):
    entry = bytearray(32)
    entry[0:11] = make_short_name(name8, ext3)
    entry[11] = attr
    struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def main():
    out_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "test_image.img"
    )

    fat = [0] * (TOTAL_CLUSTERS + 2)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF

    cluster_data = {}
    next_free_cluster = 3

    def alloc_chain(data):
        nonlocal next_free_cluster
        cluster_size = BYTES_PER_SECTOR * SECTORS_PER_CLUSTER
        chunks = [
            data[i:i + cluster_size]
            for i in range(0, len(data), cluster_size)
        ] or [b""]

        clusters = []
        for chunk in chunks:
            c = next_free_cluster
            next_free_cluster += 1
            if c >= TOTAL_CLUSTERS + 2:
                raise RuntimeError("Espace FAT32 insuffisant.")
            cluster_data[c] = chunk.ljust(cluster_size, b"\x00")
            clusters.append(c)

        for index, c in enumerate(clusters):
            fat[c] = (
                clusters[index + 1]
                if index + 1 < len(clusters)
                else 0x0FFFFFF8
            )

        return clusters[0]

    hello_data = (
        b"Hello from a FAT32 test file!\n"
        b"This is REPORT.TXT.\n"
    ) * 5
    hello_cluster = alloc_chain(hello_data)

    readme_data = b"README for the test volume.\n" * 3
    readme_cluster = alloc_chain(readme_data)

    notes_data = b"Notes inside a subdirectory.\n" * 4
    notes_cluster = alloc_chain(notes_data)

    docs_entries = bytearray()
    docs_entries += dir_entry(".", "", 0x10, 0, 0)
    docs_entries += dir_entry(
        "NOTES", "TXT", 0x20, notes_cluster, len(notes_data)
    )
    docs_cluster = alloc_chain(bytes(docs_entries))

    jpeg_data = (
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00"
        + b"\x00" * 40
        + b"FAKEJPEGDATA-CARVE-ME" * 3
        + b"\xFF\xD9"
    )
    deleted_cluster = alloc_chain(jpeg_data)

    # Free the deleted file's clusters in both FAT copies.
    c = deleted_cluster
    while True:
        nxt = fat[c]
        fat[c] = 0
        if nxt >= 0x0FFFFFF8:
            break
        c = nxt

    root_entries = bytearray()

    root_entries += dir_entry(
        "REPORT", "TXT", 0x20, hello_cluster, len(hello_data)
    )
    root_entries += dir_entry(
        "README", "TXT", 0x20, readme_cluster, len(readme_data)
    )
    root_entries += dir_entry(
        "DOCS", "", 0x10, docs_cluster, 0
    )

    # Create a deleted directory entry: first filename byte = 0xE5.
    deleted_entry = bytearray(
        dir_entry("DELETED", "JPG", 0x20, deleted_cluster, len(jpeg_data))
    )
    deleted_entry[0] = 0xE5
    root_entries += deleted_entry

    cluster_size = BYTES_PER_SECTOR * SECTORS_PER_CLUSTER
    cluster_data[ROOT_CLUSTER] = bytes(root_entries).ljust(
        cluster_size, b"\x00"
    )
    fat[ROOT_CLUSTER] = 0x0FFFFFF8

    allocated_clusters = len(cluster_data)
    free_clusters = TOTAL_CLUSTERS - allocated_clusters

    fsinfo = build_fsinfo(free_clusters, next_free_cluster)
    boot = build_boot_sector()

    fat_bytes = bytearray(FAT_SIZE_SECTORS * BYTES_PER_SECTOR)
    for index, value in enumerate(fat):
        struct.pack_into(
            "<I", fat_bytes, index * 4, value & 0x0FFFFFFF
        )

    with open(out_path, "wb") as image:
        image.write(boot)
        image.write(fsinfo)
        image.write(b"\x00" * (4 * 512))
        image.write(boot)
        image.write(fsinfo)
        image.write(b"\x00" * (24 * 512))
        image.write(fat_bytes)
        image.write(fat_bytes)

        for cluster in range(2, TOTAL_CLUSTERS + 2):
            image.write(
                cluster_data.get(
                    cluster, b"\x00" * cluster_size
                )
            )

    print("FAT32 test image created successfully.")
    print("Path:", out_path)
    print("Size:", os.path.getsize(out_path), "bytes")
    print("Deleted directory entry: DELETED.JPG")
    print("Deleted file data cluster:", deleted_cluster)


if __name__ == "__main__":
    main()
