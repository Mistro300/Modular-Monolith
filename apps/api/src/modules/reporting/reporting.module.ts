import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { PdfBuilderService } from './pdf-builder.service';
import { ReportingController, SharedReportController } from './reporting.controller';
import { ReportingService } from './reporting.service';

@Module({
  imports: [AuthModule],
  controllers: [ReportingController, SharedReportController],
  providers: [ReportingService, PdfBuilderService],
  exports: [ReportingService, PdfBuilderService],
})
export class ReportingModule {}
