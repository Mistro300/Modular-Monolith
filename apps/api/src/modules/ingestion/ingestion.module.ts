import { Module } from '@nestjs/common';
import { FindingsModule } from '../findings/findings.module';
import { IngestionController } from './ingestion.controller';
import { IngestionService } from './ingestion.service';

@Module({
  imports: [FindingsModule],
  controllers: [IngestionController],
  providers: [IngestionService],
})
export class IngestionModule {}
