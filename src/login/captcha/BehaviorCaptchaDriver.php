<?php
declare(strict_types=1);

namespace wise\login\captcha;

/**
 * 行为验证码驱动（Geetest v4 兼容别名）
 *
 * 与 {@see GeetestV4CaptchaDriver} 共用极验 v4 服务端二次校验实现；
 * 保留此类别名以兼容按旧名称引用的业务代码。
 */
class BehaviorCaptchaDriver extends GeetestV4CaptchaDriver
{
}
