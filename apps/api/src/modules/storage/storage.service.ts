import crypto from 'node:crypto';
import {
  CreateBucketCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { BadRequestException, Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import sharp from 'sharp';

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Validate raw magic bytes (blocks SVG/HTML/script polyglots regardless of Content-Type)
 */
export function detectAllowedImageMagic(buf: Buffer): 'png' | 'jpeg' | 'webp' | null {
  if (buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'png';
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'jpeg';
  }
  // WebP: RIFF....WEBP
  if (
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

@Injectable()
export class StorageService implements OnModuleInit {
  private readonly logger = new Logger(StorageService.name);
  private readonly s3: S3Client;
  private readonly evidenceBucket: string;
  private readonly reportsBucket: string;

  constructor(private readonly config: ConfigService) {
    const endpoint = this.config.get<string>('S3_ENDPOINT') ?? 'http://localhost:9010';
    const region = this.config.get<string>('S3_REGION') ?? 'us-east-1';
    const accessKeyId = this.config.get<string>('S3_ACCESS_KEY') ?? 'vulnops_minio_access';
    const secretAccessKey =
      this.config.get<string>('S3_SECRET_KEY') ?? 'vulnops_minio_secret_key_change_me';

    this.evidenceBucket = this.config.get<string>('S3_BUCKET_EVIDENCE') ?? 'vuln-evidence';
    this.reportsBucket = this.config.get<string>('S3_BUCKET_REPORTS') ?? 'vuln-reports';

    this.s3 = new S3Client({
      endpoint,
      region,
      credentials: { accessKeyId, secretAccessKey },
      forcePathStyle: true,
    });
  }

  async onModuleInit(): Promise<void> {
    await Promise.all([
      this.ensureBucket(this.evidenceBucket),
      this.ensureBucket(this.reportsBucket),
    ]);
  }

  private async ensureBucket(bucket: string): Promise<void> {
    try {
      await this.s3.send(new HeadBucketCommand({ Bucket: bucket }));
    } catch {
      try {
        await this.s3.send(new CreateBucketCommand({ Bucket: bucket }));
        this.logger.log(`Initialized private S3/MinIO bucket: ${bucket}`);
      } catch (err) {
        this.logger.warn(`Could not auto-initialize bucket "${bucket}": ${err instanceof Error ? err.message : err}`);
      }
    }
  }

  /**
   * Validates magic bytes, strips ALL EXIF/GPS/XMP metadata by re-encoding via sharp,
   * and uploads to private MinIO/S3 bucket.
   */
  async uploadSanitizedScreenshot(
    assessmentId: string,
    findingId: string,
    rawBuffer: Buffer,
  ): Promise<{ storageKey: string; exifStripped: true; sizeBytes: number }> {
    if (!rawBuffer || rawBuffer.length === 0) {
      throw new BadRequestException('Uploaded image file is empty');
    }
    if (rawBuffer.length > MAX_IMAGE_BYTES) {
      throw new BadRequestException('Image exceeds maximum allowed size of 5 MB');
    }

    const detected = detectAllowedImageMagic(rawBuffer);
    if (!detected) {
      throw new BadRequestException('Only PNG, JPEG, and WebP images are permitted (SVG/HTML blocked)');
    }

    // Re-encoding through sharp without .withMetadata() strips EXIF, GPS, IPTC, XMP completely
    let cleanPng: Buffer;
    try {
      cleanPng = await sharp(rawBuffer, { limitInputPixels: 25_000_000 })
        .rotate()
        .png({ compressionLevel: 8 })
        .toBuffer();
    } catch {
      throw new BadRequestException('Corrupted or unsupported image payload');
    }

    const storageKey = `evidence/${assessmentId}/${findingId}/${crypto.randomUUID()}.png`;

    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.evidenceBucket,
        Key: storageKey,
        Body: cleanPng,
        ContentType: 'image/png',
        Metadata: {
          'exif-stripped': 'true',
          'assessment-id': assessmentId,
          'finding-id': findingId,
        },
      }),
    );

    return {
      storageKey,
      exifStripped: true,
      sizeBytes: cleanPng.length,
    };
  }

  async getSignedEvidenceUrl(storageKey: string, expiresInSeconds = 900): Promise<string> {
    const command = new GetObjectCommand({
      Bucket: this.evidenceBucket,
      Key: storageKey,
    });
    return getSignedUrl(this.s3, command, { expiresIn: expiresInSeconds });
  }

  async deleteEvidenceObject(storageKey: string): Promise<void> {
    await this.s3.send(
      new DeleteObjectCommand({
        Bucket: this.evidenceBucket,
        Key: storageKey,
      }),
    );
  }

  /**
   * Used by the trusted PDF Builder Worker to pre-fetch EXIF-stripped screenshots
   * and embed them as Base64 Data URIs before handing the bundle to the air-gapped
   * (--network=none) Playwright container.
   */
  async getEvidenceObjectBuffer(storageKey: string): Promise<Buffer> {
    const res = await this.s3.send(
      new GetObjectCommand({
        Bucket: this.evidenceBucket,
        Key: storageKey,
      }),
    );
    const bytes = await res.Body?.transformToByteArray();
    if (!bytes) {
      throw new BadRequestException('Failed to read evidence object from storage');
    }
    return Buffer.from(bytes);
  }

  async saveReportPdf(assessmentId: string, snapshotId: string, pdfBuffer: Buffer): Promise<string> {
    const key = `reports/${assessmentId}/${snapshotId}/${crypto.randomUUID()}.pdf`;
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.reportsBucket,
        Key: key,
        Body: pdfBuffer,
        ContentType: 'application/pdf',
      }),
    );
    return key;
  }
}
