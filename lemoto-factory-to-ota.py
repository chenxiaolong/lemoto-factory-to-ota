#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 Andrew Gunnerson
# SPDX-License-Identifier: GPL-3.0-only

import argparse
import dataclasses
import errno
import hashlib
import os
import pathlib
import shlex
import struct
import subprocess
import sys
import tempfile
import typing
import xml.etree.ElementTree as ET
import zipfile

import tomlkit

from lib.apex_manifest_pb2 import ApexManifest
from lib.models import (
    LpMetadata,
    OtaDeviceState,
    OtaInfo,
    OtaMetadata,
    OtaPartitionState,
    PayloadApexInfo,
    PayloadDynamicPartitionGroup,
    PayloadDynamicPartitionMetadata,
    PayloadInfo,
    PayloadManifest,
    PayloadPartition,
    PayloadSuperBlockDevice,
)
from lib.ota_metadata_pb2 import ApexInfo, ApexMetadata

PACK_HEADER = b'SINGLE_N_LONELY'
PACK_FOOTER = b'LONELY_N_SINGLE'


def cmd(*args, cwd = pathlib.Path.cwd()):
    # Make all paths absolute so that they work regardless of which directory
    # we're running from.
    args = list(args)
    for i, arg in enumerate(args):
        if isinstance(arg, pathlib.Path):
            args[i] = arg.absolute()
    cwd = cwd.absolute()

    cmd = ' '.join(shlex.quote(str(arg)) for arg in args)
    print(f'Running: {cmd} [cwd: {cwd}]', file=sys.stderr)

    subprocess.check_call(args, cwd=cwd)


def load_toml(path: pathlib.Path) -> dict[str, typing.Any]:
    with open(path, 'r') as f:
        return tomlkit.load(f)


def save_toml(path: pathlib.Path, data: dict[str, typing.Any]):
    with open(path, 'w') as f:
        tomlkit.dump(data, f)


def enforce_safe_name(name: str):
    if pathlib.Path(name).name != name:
        raise ValueError(f'Unsafe name: {name}')


def copy_partial(f_in: typing.BinaryIO, f_out: typing.BinaryIO, size: int):
    while size > 0:
        data = f_in.read(min(size, 1024 * 1024))
        if not data:
            break

        f_out.write(data)

        size -= len(data)

    if size > 0:
        raise Exception(f'Expected {size} more bytes, but hit EOF')


@dataclasses.dataclass
class FlashStep:
    md5: str
    filename: str
    partition: str


def parse_flash_steps(z: zipfile.ZipFile) -> list[FlashStep]:
    with z.open('servicefile.xml', 'r') as f:
        tree = ET.parse(f)

    root = tree.getroot()

    for node in root.iter('steps'):
        if node.attrib.get('interface') == 'AP':
            steps_node = node
            break
    else:
        raise ValueError('<steps interface="AP"> tag not found')

    steps: list[FlashStep] = []

    for node in steps_node.iter('step'):
        if node.attrib.get('operation') != 'flash':
            continue

        filename = node.attrib['filename']
        enforce_safe_name(filename)

        partition = node.attrib['partition']
        enforce_safe_name(partition)

        # update_engine cannot modify the partition table.
        if partition == 'partition':
            continue

        steps.append(FlashStep(
            md5=node.attrib['MD5'],
            filename=filename,
            partition=partition,
        ))

    if not steps:
        raise ValueError('No suitable <step> tags found')

    return steps


def extract_check_md5(z: zipfile.ZipFile, step: FlashStep, output: pathlib.Path):
    print(f'Extracting from factory image: {step.filename}')

    hasher = hashlib.md5()

    with (
        z.open(step.filename, 'r') as f_in,
        open(output, 'wb') as f_out,
    ):
        while data := f_in.read(1024 * 1024):
            hasher.update(data)
            f_out.write(data)

    md5 = hasher.hexdigest()
    if md5 != step.md5:
        raise ValueError(f'Expected MD5 {step.md5}, but have {md5}: {step.filename}')


def read_pack_header(f: typing.BinaryIO) -> tuple[bytes, int]:
    data = f.read(256)
    if len(data) != 256:
        raise ValueError(f'Incomplete pack header: {data!r}')

    name = data[:248].rstrip(b'\0')
    size, = struct.unpack('<Q', data[248:])

    return name, size


@dataclasses.dataclass
class PackRecipeStep:
    filename: str
    partition: str


def parse_pack_recipe(path: pathlib.Path) -> list[PackRecipeStep]:
    with open(path, 'r') as f:
        tree = ET.parse(f)

    root = tree.getroot()
    if root.tag != 'recipe':
        raise ValueError('Root node is not <recipe>')

    steps: list[PackRecipeStep] = []

    for node in root.iter('flash'):
        filename = node.attrib['filename']
        enforce_safe_name(filename)

        partition = node.attrib['partition']
        enforce_safe_name(partition)

        steps.append(PackRecipeStep(
            filename=filename,
            partition=partition,
        ))

    if not steps:
        raise ValueError('No <flash> tags found')

    return steps


def parse_pack_package(path: pathlib.Path) -> list[PackRecipeStep]:
    with open(path, 'r') as f:
        tree = ET.parse(f)

    root = tree.getroot()
    if root.tag != 'package':
        raise ValueError('Root node is not <package>')

    recipe = None

    for node in root.iter('recipe'):
        if recipe is not None:
            raise ValueError('Multiple <recipe> tags is not supported')

        recipe = node

    if recipe is None:
        raise ValueError('No <recipe> tags found')

    filename = recipe.attrib['filename']
    enforce_safe_name(filename)

    recipe_path = path.parent / filename

    return parse_pack_recipe(recipe_path)


def parse_pack_index(path: pathlib.Path) -> list[PackRecipeStep]:
    with open(path, 'r') as f:
        tree = ET.parse(f)

    root = tree.getroot()
    if root.tag != 'index':
        raise ValueError('Root node is not <index>')

    package = None

    for node in root.iter('package'):
        if package is not None:
            raise ValueError('Multiple <package> tags is not supported')

        package = node

    if package is None:
        raise ValueError('No <package> tags found')

    filename = package.attrib['filename']
    enforce_safe_name(filename)

    package_path = path.parent / filename

    return parse_pack_package(package_path)


def calc_padding(offset: int, page_size: int) -> int:
    if page_size.bit_count() != 1:
        raise ValueError(f'{page_size} is not a power of 2')

    return (page_size - (offset & (page_size - 1))) & (page_size - 1)


def extract_pack_file(pack_file: pathlib.Path, output_dir: pathlib.Path):
    block_size = 4096

    with tempfile.TemporaryDirectory(dir=output_dir) as temp_dir:
        temp_dir = pathlib.Path(temp_dir)

        sizes = {}

        with open(pack_file, 'rb') as f:
            first = True

            while True:
                name, size = read_pack_header(f)
                if first:
                    if name != PACK_HEADER:
                        raise ValueError(f'Invalid first pack entry: {name:?}')

                    first = False
                    continue
                elif name == PACK_FOOTER:
                    break

                name = name.decode('ascii')
                enforce_safe_name(name)

                with open(temp_dir / name, 'wb') as f_out:
                    copy_partial(f, f_out, size)

                padding = calc_padding(size, block_size)
                f.seek(padding, os.SEEK_CUR)

                sizes[name] = size + padding

        steps = parse_pack_index(temp_dir / 'index.xml')

        for step in steps:
            source_file = temp_dir / step.filename
            target_file = output_dir / f'{step.partition}.img'

            # Re-add padding up to the block size since the payload.bin format
            # requires it.
            size = sizes[step.filename]

            with open(temp_dir / step.filename, 'r+b') as f:
                f.truncate(size)

            source_file.replace(target_file)


ZipEntryType = typing.Literal['raw', 'sparse', 'pack']


def detect_entry_type(z: zipfile.ZipFile, step: FlashStep) -> ZipEntryType:
    if '_sparsechunk.' in step.filename:
        return 'sparse'

    with z.open(step.filename, 'r') as f:
        data = f.read(len(PACK_HEADER))
        if data == PACK_HEADER:
            return 'pack'

    return 'raw'


def extract_factory_image(
    factory: pathlib.Path,
    images_dir: pathlib.Path,
    super_dir: pathlib.Path,
    packs_dir: pathlib.Path,
):
    with zipfile.ZipFile(factory, 'r') as z:
        steps = parse_flash_steps(z)

        for step in steps:
            entry_type = detect_entry_type(z, step)

            match entry_type:
                case 'raw':
                    marker_file = images_dir / f'{step.partition}.done'
                    target_file = images_dir / f'{step.partition}.img'
                    if marker_file.exists():
                        continue

                    extract_check_md5(z, step, target_file)

                    marker_file.write_bytes(b'')

                case 'sparse':
                    marker_file = super_dir / f'{step.filename}.done'
                    chunk_file = super_dir / f'{step.filename}.img'
                    target_file = super_dir / f'{step.partition}.img'
                    if marker_file.exists():
                        continue

                    extract_check_md5(z, step, chunk_file)

                    cmd(
                        'avbroot', 'sparse', 'unpack',
                        '--preserve', '-q',
                        '-i', chunk_file,
                        '-o', target_file,
                    )

                    chunk_file.unlink()
                    marker_file.write_bytes(b'')

                case 'pack':
                    pack_file = packs_dir / f'{step.partition}.img'
                    marker_file = packs_dir / f'{step.partition}.done'
                    if marker_file.exists():
                        continue

                    extract_check_md5(z, step, pack_file)
                    extract_pack_file(pack_file, images_dir)

                    pack_file.unlink()
                    marker_file.write_bytes(b'')


def parse_dynamic_partitions(super_info: LpMetadata) -> PayloadDynamicPartitionGroup:
    for group in super_info.slots[0].groups:
        if group.name != 'default':
            partitions: list[str] = []

            for partition in group.partitions:
                enforce_safe_name(partition.name)

                partitions.append(partition.name.removesuffix('_a'))

            return PayloadDynamicPartitionGroup(
                name=group.name.removesuffix('_a'),
                size=group.maximum_size,
                partition_names=partitions,
            )

    raise ValueError(f'Missing dynamic partition group: {super_info}')


def unpack_lp_image(
    super_dir: pathlib.Path,
    images_dir: pathlib.Path,
) -> tuple[PayloadDynamicPartitionGroup, list[PayloadSuperBlockDevice]]:
    marker_file = super_dir / 'super.done'
    super_img = super_dir / 'super.img'
    super_toml = super_dir / 'lp.toml'

    done = marker_file.exists()

    if not done:
        cmd(
            'avbroot', 'lp', 'unpack',
            '-q',
            '-i', super_img.name,
            '--output-info', super_toml.name,
            cwd=super_dir,
        )

    super_info = LpMetadata.model_validate(load_toml(super_toml))
    dpg = parse_dynamic_partitions(super_info)

    block_devices = [
        PayloadSuperBlockDevice(name=d.partition_name, size=d.size)
        for d in super_info.slots[0].block_devices
    ]

    if not done:
        lp_images_dir = super_dir / 'lp_images'

        for partition in dpg.partition_names:
            source_a = lp_images_dir / f'{partition}_a.img'
            source_b = lp_images_dir / f'{partition}_b.img'
            target = images_dir / f'{partition}.img'

            source_a.replace(target)
            source_b.unlink()

        lp_images_dir.rmdir()
        super_img.unlink()

        marker_file.write_bytes(b'')

    return dpg, block_devices


def keep_fs_file(name: str) -> bool:
    return name.endswith(('.apex', 'capex', '.prop'))


def unpack_fs_image(path: pathlib.Path, output_dir: pathlib.Path) -> str:
    marker_file = output_dir / 'done'

    if not marker_file.exists():
        cmd('afsr', 'unpack', '-i', path, cwd=output_dir)

        fs_tree_dir = output_dir / 'fs_tree'

        for root, dirs, files in os.walk(fs_tree_dir, topdown=False):
            root = pathlib.Path(root)

            for file in files:
                if not keep_fs_file(file):
                    (root / file).unlink()

            for dir in dirs:
                try:
                    (root / dir).rmdir()
                except OSError as e:
                    if e.errno != errno.ENOTEMPTY:
                        raise

        marker_file.write_bytes(b'')

    info = load_toml(output_dir / 'fs_metadata.toml')

    match info['metadata']['type']:
        case 'ext':
            return 'ext4'
        case 'erofs':
            return 'erofs'
        case fs_type:
            raise ValueError(f'Unsupported afsr filesystem type: {fs_type}')


def parse_build_prop(path: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}

    with open(path, 'r') as f:
        for line in f:
            line = line.strip()

            if not line or line.startswith('#') or line.startswith('import '):
                continue

            key, delim, value = line.partition('=')
            if not delim:
                raise ValueError(f'Invalid build.prop line: {line!r}')

            result[key] = value

    return result


def parse_build_props(
    filesystems: pathlib.Path,
    dpg: PayloadDynamicPartitionGroup,
) -> dict[str, dict[str, str]]:
    props: dict[str, dict[str, str]] = {}

    for name in dpg.partition_names:
        fs_tree = filesystems / name / 'fs_tree'

        if name == 'system':
            build_prop_path = fs_tree / 'system' / 'build.prop'
        elif name == 'vendor':
            build_prop_path = fs_tree / 'build.prop'
        else:
            build_prop_path = fs_tree / 'etc' / 'build.prop'

        props[name] = parse_build_prop(build_prop_path)

    return props


def parse_apex(path: pathlib.Path) -> PayloadApexInfo:
    apex_info = PayloadApexInfo()

    with zipfile.ZipFile(path, 'r') as z:
        for info in z.infolist():
            if info.filename == 'original_apex':
                apex_info.is_compressed = True
                apex_info.decompressed_size = info.file_size
            elif info.filename == 'apex_manifest.pb':
                with z.open(info, 'r') as f:
                    manifest = ApexManifest()
                    manifest.ParseFromString(f.read())

                    apex_info.package_name = manifest.name
                    apex_info.version = manifest.version

    return apex_info


def parse_apex_infos(
    filesystems: pathlib.Path,
    dpg: PayloadDynamicPartitionGroup,
) -> list[PayloadApexInfo]:
    apex_infos: list[PayloadApexInfo] = []

    for name in dpg.partition_names:
        fs_tree = filesystems / name / 'fs_tree'

        if name == 'system':
            apex_dir = fs_tree / 'system' / 'apex'
        else:
            apex_dir = fs_tree / 'apex'

        if not apex_dir.exists():
            continue

        for apex in sorted(
            a for a in apex_dir.iterdir()
            if a.name.endswith('.apex') or a.name.endswith('.capex')
        ):
            apex_infos.append(parse_apex(apex))

    return apex_infos


def create_payload_toml(
    payload_images: pathlib.Path,
    dpg: PayloadDynamicPartitionGroup,
    super_devices: list[PayloadSuperBlockDevice],
    fs_types: dict[str, str],
    build_props: dict[str, dict[str, str]],
    apex_infos: list[PayloadApexInfo],
    payload_toml: pathlib.Path,
):
    partitions = [i.name.removesuffix('.img') for i in payload_images.glob('*.img')]
    partitions.sort()

    info = PayloadInfo(version=2, manifest=PayloadManifest())
    info.manifest.block_size = 4096
    info.manifest.minor_version = 0
    info.manifest.security_patch_level = \
        build_props['system']['ro.build.version.security_patch']

    for name in partitions:
        partition = PayloadPartition(partition_name=name)

        if name in dpg.partition_names:
            partition.version = build_props[name][f'ro.{name}.build.date.utc']

        # We can only guess based on what AOSP does.
        if name == 'system':
            partition.run_postinstall = True
            partition.postinstall_path = 'system/bin/otapreopt_script'
            partition.filesystem_type = fs_types[name]
            partition.postinstall_optional = True
        elif name == 'vendor':
            partition.run_postinstall = True
            partition.postinstall_path = 'bin/checkpoint_gc'
            partition.filesystem_type = fs_types[name]
            partition.postinstall_optional = True

        info.manifest.partitions.append(partition)

    info.manifest.max_timestamp = \
        max(int(p.version) for p in info.manifest.partitions if p.version)

    info.manifest.dynamic_partition_metadata = PayloadDynamicPartitionMetadata(
        snapshot_enabled=True,
        vabc_enabled=True,
        vabc_compression_param='lz4',
        cow_version=3,
        compression_factor=65536,
        groups=[dpg],
        block_devices=super_devices,
    )

    info.manifest.apex_info = apex_infos

    save_toml(payload_toml, info.model_dump(exclude_none=True))


def create_ota_toml(
    dpg: PayloadDynamicPartitionGroup,
    build_props: dict[str, dict[str, str]],
    ota_toml: pathlib.Path,
):
    codename = build_props['vendor']['ro.product.vendor.device']

    # ro.build.version.incremental is built at runtime in Motorola's fork of
    # init: PropertyLoadBootDefaults().
    vendor_incremental = build_props['vendor']['ro.vendor.build.version.incremental']
    system_incremental = build_props['system']['ro.system.build.version.incremental']
    incremental_suffix = build_props['system'].get('ro.build.version.incremental.suffix', '')
    incremental = f'{vendor_incremental}-{system_incremental}{incremental_suffix}'

    info = OtaInfo(
        # avbroot will generate care_map.pb.
        files=['apex_info.pb', 'payload.bin', 'payload_properties.txt'],
        metadata=OtaMetadata(
            type="AB",
            wipe=False,
            downgrade=False,
            property_files={},
            precondition=OtaDeviceState(
                device=[codename],
                build=[],
                build_incremental='',
                timestamp=0,
                sdk_level='',
                security_patch_level='',
                partition_state=[],
            ),
            postcondition=OtaDeviceState(
                device=[codename],
                build=[build_props['vendor']['ro.vendor.build.fingerprint']],
                build_incremental=incremental,
                timestamp=int(build_props['system']['ro.build.date.utc']),
                sdk_level=build_props['system']['ro.build.version.sdk'],
                security_patch_level=build_props['system']['ro.build.version.security_patch'],
                partition_state=[],
            ),
            required_cache=0,
            spl_downgrade=False,
        ),
    )

    for name in sorted(dpg.partition_names):
        fingerprint = build_props[name][f'ro.{name}.build.fingerprint']
        device = build_props[name].get(f'ro.product.{name}.device')

        # The Signature 27 firmware is missing ro.product.product.device.
        if device is None:
            device = fingerprint.split(':')[0].split('/')[2]

        info.metadata.postcondition.partition_state.append(OtaPartitionState(
            partition_name=name,
            device=[device],
            build=[fingerprint],
            version=build_props[name][f'ro.{name}.build.date.utc'],
        ))

    save_toml(ota_toml, info.model_dump(exclude_none=True))


def create_apex_info(
    apex_infos: list[PayloadApexInfo],
    apex_info_pb: pathlib.Path,
):
    metadata = ApexMetadata()

    for payload_apex_info in apex_infos:
        apex_info = ApexInfo()
        apex_info.package_name = payload_apex_info.package_name
        apex_info.version = payload_apex_info.version
        apex_info.is_compressed = payload_apex_info.is_compressed or False
        apex_info.decompressed_size = payload_apex_info.decompressed_size or 0

        metadata.apex_info.append(apex_info)

    with open(apex_info_pb, 'wb') as f:
        f.write(metadata.SerializeToString())


def generate_ota(
    input_factory: pathlib.Path,
    output_ota: pathlib.Path,
    work_dir: pathlib.Path,
):
    ota_dir = work_dir / 'ota'
    ota_dir.mkdir(parents=True, exist_ok=True)

    ota_files = ota_dir / 'ota_files'
    ota_files.mkdir(exist_ok=True)

    payload_images = ota_dir / 'payload_images'
    payload_images.mkdir(exist_ok=True)

    super_dir = work_dir / 'super'
    super_dir.mkdir(exist_ok=True)

    packs_dir = work_dir / 'packs'
    packs_dir.mkdir(exist_ok=True)

    filesystems = work_dir / 'filesystems'
    filesystems.mkdir(exist_ok=True)

    extract_factory_image(input_factory, payload_images, super_dir, packs_dir)

    dpg, super_devices = unpack_lp_image(super_dir, payload_images)

    fs_types = {}
    for name in dpg.partition_names:
        extracted = filesystems / name
        extracted.mkdir(exist_ok=True)

        fs_types[name] = unpack_fs_image(payload_images / f'{name}.img', extracted)

    build_props = parse_build_props(filesystems, dpg)
    apex_infos = parse_apex_infos(filesystems, dpg)

    payload_toml = ota_dir / 'payload.toml'
    create_payload_toml(
        payload_images,
        dpg,
        super_devices,
        fs_types,
        build_props,
        apex_infos,
        payload_toml,
    )

    ota_toml = ota_dir / 'ota.toml'
    create_ota_toml(dpg, build_props, ota_toml)

    apex_info_pb = ota_files / 'apex_info.pb'
    create_apex_info(apex_infos, apex_info_pb)

    # We intentionally use an ephemeral signing keypair. The output is not meant
    # to be flashed. It must be patched with avbroot first.
    ota_key = work_dir / 'ota.key'
    ota_cert = work_dir / 'ota.crt'

    if not ota_key.exists():
        cmd(
            'avbroot', 'key', 'generate-key',
            '-t', 'rsa4096',
            '-o', ota_key,
            '--pass-file', os.devnull,
        )
    if not ota_cert.exists():
        cmd(
            'avbroot', 'key', 'generate-cert',
            '-k', ota_key,
            '-o', ota_cert,
        )

    # Pixel devices include bootloader partitions in the AVB metadata, so
    # verifying ensures they were not omitted.
    cmd('avbroot', 'avb', 'verify', '-i', payload_images / 'vbmeta.img')

    if int(build_props['vendor']['ro.product.first_api_level']) >= 37:
        compression_args = ['--payload-op-algo', 'zstd']
    else:
        compression_args = []

    # Create the OTA!
    cmd(
        'avbroot', 'zip', 'pack', '-q',
        '-o', output_ota,
        '-k', ota_key,
        '-c', ota_cert,
        '--payload',
        *compression_args,
        cwd=ota_dir,
    )


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        '-i', '--input',
        required=True,
        type=pathlib.Path,
        help='Input factory image',
    )
    parser.add_argument(
        '-o', '--output',
        required=True,
        type=pathlib.Path,
        help='Output OTA',
    )
    parser.add_argument(
        '-w', '--work-dir',
        type=pathlib.Path,
        help='Working directory (for debugging)',
    )

    return parser.parse_args()


def main():
    args = parse_args()

    if args.work_dir is not None:
        generate_ota(args.input, args.output, args.work_dir)
    else:
        with tempfile.TemporaryDirectory() as work_dir:
            generate_ota(args.input, args.output, pathlib.Path(work_dir))


if __name__ == '__main__':
    main()
