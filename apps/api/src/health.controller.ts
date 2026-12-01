import { Controller, Get } from '@nestjs/common';
import { Public } from './modules/auth/decorators/auth.decorators';

@Controller('health')
export class HealthController {
  @Public()
  @Get()
  check() {
    return {
      status: 'ok',
      service: 'vulnops-api',
      phase: 1,
      timestamp: new Date().toISOString(),
    };
  }
}
