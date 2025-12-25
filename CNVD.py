"""
CNVD漏洞信息爬取器 - 单线程版本
支持页面区间爬取、断点续传、错误重试等功能
"""
import json
import logging
import os
import time
import argparse
from typing import List, Dict, Optional
import requests
from lxml import etree
from urllib3.exceptions import InsecureRequestWarning
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


# LoggerFactory 实现
class LoggerFactory:
    @staticmethod
    def get_logger(name, level=logging.INFO):
        logger = logging.getLogger(name)
        logger.setLevel(level)

        if not logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            logger.addHandler(handler)

        return logger


_logger = LoggerFactory.get_logger(__name__, logging.DEBUG)


class CNVDCrawler:
    """CNVD 漏洞信息爬取 - 单线程版本"""

    DETAILS_FILE_PTH = "./result/vul_cnvd_details.json"
    ITEMS_FILE_PTH = "./result/vul_cnvd_items.json"
    PROGRESS_FILE_PTH = "./result/progress.json"

    def __init__(self, start_page: int = 1, end_page: int = 1, max_retries: int = 3,
                 headless: bool = True, resume: bool = False):
        """
        初始化爬虫
        :param start_page: 起始页码（包含）
        :param end_page: 结束页码（包含）
        :param max_retries: 每个请求的最大重试次数
        :param headless: 是否使用无头模式
        :param resume: 是否从上次中断处继续
        """
        self.start_page = start_page
        self.end_page = end_page
        self.max_retries = max_retries
        self.headless = headless
        self.resume = resume
        self._ensure_output_dir()

        # 加载进度
        self.progress = self._load_progress() if resume else {
            'completed_pages': [],
            'completed_urls': [],
            'failed_urls': []
        }

    def _ensure_output_dir(self):
        """确保输出目录存在"""
        output_dir = os.path.dirname(self.DETAILS_FILE_PTH)
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)
            _logger.info(f"创建输出目录: {output_dir}")

    def _load_progress(self) -> Dict:
        """加载进度文件"""
        if os.path.exists(self.PROGRESS_FILE_PTH):
            try:
                with open(self.PROGRESS_FILE_PTH, 'r', encoding='utf-8') as f:
                    progress = json.load(f)
                    _logger.info(f"加载进度: 已完成 {len(progress.get('completed_pages', []))} 页, "
                               f"{len(progress.get('completed_urls', []))} 个URL")
                    return progress
            except Exception as e:
                _logger.error(f"加载进度文件失败: {e}")
        return {'completed_pages': [], 'completed_urls': [], 'failed_urls': []}

    def _save_progress(self):
        """保存进度到文件"""
        try:
            with open(self.PROGRESS_FILE_PTH, 'w', encoding='utf-8') as f:
                json.dump(self.progress, f, ensure_ascii=False, indent=2)
        except Exception as e:
            _logger.error(f"保存进度文件失败: {e}")

    @staticmethod
    def parse_detail(html, url: str) -> Dict:
        """
        解析漏洞详情页面
        """
        item = {}

        # URL
        item["cn_url"] = url

        # 获取漏洞标题
        item["cn_title"] = html.xpath(
            "//div[@class='blkContainerPblk']/div[@class='blkContainerSblk']/h1/text()")
        if item["cn_title"]:
            item["cn_title"] = item["cn_title"][0].strip()
        else:
            item["cn_title"] = 'Null'

        # 获取漏洞公开日期
        item["pub_date"] = html.xpath(
            "//div[@class='tableDiv']/table[@class='gg_detail']//tr[2]/td[2]/text()")
        if item["pub_date"]:
            item["pub_date"] = "".join([i.strip() for i in item["pub_date"]])
        else:
            item["pub_date"] = '2000-01-01'

        # 获取漏洞危害级别
        item["hazard_level"] = html.xpath(
            "//td[text()='危害级别']/following-sibling::td[1]/text()")
        if item["hazard_level"]:
            item["hazard_level"] = "".join(
                [i.replace("(", "").replace(")", "").strip() for i in item["hazard_level"]])
        else:
            item["hazard_level"] = 'Null'

        # 获取漏洞影响的产品
        item["cn_impact"] = html.xpath(
            "//td[text()='影响产品']/following-sibling::td[1]/text()")
        if item["cn_impact"]:
            item["cn_impact"] = "   ;   ".join([i.strip() for i in item["cn_impact"]])
        else:
            item["cn_impact"] = 'Null'

        # 获取cnvd id
        item["cnvd_id"] = html.xpath(
            "//td[text()='CNVD-ID']/following-sibling::td[1]/text()")
        if item["cnvd_id"]:
            item["cnvd_id"] = "".join([i.strip() for i in item["cnvd_id"]])
        else:
            item["cnvd_id"] = 'Null'

        # 获取cve id
        item["cve_id"] = html.xpath(
            "//td[text()='CVE ID']/following-sibling::td[1]//text()")
        if item["cve_id"]:
            item["cve_id"] = "".join([i.strip() for i in item["cve_id"]])
        else:
            item["cve_id"] = 'Null'

        # 获取漏洞类型
        item["cn_types"] = html.xpath(
            "//td[text()='漏洞类型']/following-sibling::td[1]//text()")
        if item["cn_types"]:
            item["cn_types"] = "".join([i.strip() for i in item["cn_types"]])
        else:
            item["cn_types"] = 'Null'

        # 获取漏洞描述
        item["cn_describe"] = html.xpath(
            "//td[text()='漏洞描述']/following-sibling::td[1]//text()")
        if item["cn_describe"]:
            item["cn_describe"] = "".join(
                [i.strip() for i in item["cn_describe"]]).replace("\u200b", "")
        else:
            item["cn_describe"] = 'Null'

        # 获取漏洞的参考链接
        item["cn_reference"] = html.xpath(
            "//td[text()='参考链接']/following-sibling::td[1]/a/@href")
        if item["cn_reference"]:
            item["cn_reference"] = item["cn_reference"][0].replace('\r', '')
        else:
            item["cn_reference"] = 'Null'

        # 获取漏洞的解决方案
        item["cn_solution"] = html.xpath(
            "//td[text()='漏洞解决方案']/following-sibling::td[1]//text()")
        if item["cn_solution"]:
            item["cn_solution"] = "".join([i.strip() for i in item["cn_solution"]])
        else:
            item["cn_solution"] = 'Null'

        # 获取漏洞厂商补丁
        item["cn_patch"] = html.xpath(
            "//td[text()='厂商补丁']/following-sibling::td[1]/a")
        if item["cn_patch"]:
            patch_list = []
            for i in item["cn_patch"]:
                try:
                    patch_text = i.xpath("./text()")[0]
                    patch_href = "http://www.cnvd.org.cn" + i.xpath("./@href")[0]
                    patch_list.append(f"{patch_text}:{patch_href}")
                except IndexError:
                    pass
            item["cn_patch"] = "; ".join(patch_list) if patch_list else 'Null'
        else:
            item["cn_patch"] = 'Null'

        return item

    def get_vul_details(self, url: str) -> Optional[Dict]:
        """
        获取单个漏洞的详细信息（带重试机制）
        """
        full_url = "https://www.cnvd.org.cn" + url

        for attempt in range(self.max_retries):
            try:
                _logger.info(f"正在抓取漏洞详情 (尝试 {attempt + 1}/{self.max_retries}): {full_url}")

                with sync_playwright() as p:
                    browser = p.chromium.launch(
                        headless=self.headless,
                        slow_mo=50,
                        args=["--disable-blink-features=AutomationControlled"]
                    )

                    context = browser.new_context(
                        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
                    )

                    page = context.new_page()
                    page.goto(full_url, wait_until="networkidle", timeout=30000)

                    # 等待 JS challenge 执行完成
                    page.wait_for_timeout(3000)
                    content = page.content()
                    browser.close()

                html_tree = etree.HTML(content)
                details = self.parse_detail(html_tree, full_url)

                _logger.info(f"✓ 漏洞详情抓取成功: {details.get('cn_title', 'N/A')}")
                return details

            except PlaywrightTimeoutError as e:
                _logger.warning(f"超时错误 (尝试 {attempt + 1}/{self.max_retries}): {e}")
                if attempt < self.max_retries - 1:
                    time.sleep(2)
            except Exception as e:
                _logger.error(f"获取漏洞详情失败 (尝试 {attempt + 1}/{self.max_retries}): {e}")
                if attempt < self.max_retries - 1:
                    time.sleep(2)

        _logger.error(f"✗ 获取漏洞详情最终失败: {full_url}")
        return None

    def get_items_lst(self, page: int) -> List[str]:
        """
        获取cnvd页面中漏洞的链接列表（带重试机制）
        """
        url = f"https://www.cnvd.org.cn/flaw/list?flag=true&max=10&offset={(page - 1) * 10}"

        for attempt in range(self.max_retries):
            try:
                _logger.info(f"正在获取第 {page} 页漏洞列表 (尝试 {attempt + 1}/{self.max_retries}): {url}")
                results = []

                with sync_playwright() as p:
                    browser = p.chromium.launch(
                        headless=self.headless,
                        slow_mo=50,
                        args=["--disable-blink-features=AutomationControlled"]
                    )

                    context = browser.new_context(
                        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
                    )

                    page_obj = context.new_page()
                    page_obj.goto(url, wait_until="networkidle", timeout=30000)

                    # 等待 JS challenge 执行完成
                    page_obj.wait_for_timeout(3000)

                    # 再次访问页面确保内容加载
                    page_obj.goto(url, timeout=30000)

                    tbody_selector = (
                        "body > div.mw.Main.clearfix > div.blkContainer > "
                        "div > div:nth-child(2) > table > tbody"
                    )

                    page_obj.wait_for_selector(tbody_selector, timeout=10000)

                    # 定位 tbody 下所有 a 标签
                    links = page_obj.locator(f"{tbody_selector} a")

                    for i in range(links.count()):
                        href = links.nth(i).get_attribute("href")
                        if href:
                            results.append(href)

                    browser.close()

                _logger.info(f"✓ 第 {page} 页获取成功，找到 {len(results)} 个漏洞链接")
                return results

            except PlaywrightTimeoutError as e:
                _logger.warning(f"超时错误 (尝试 {attempt + 1}/{self.max_retries}): {e}")
                if attempt < self.max_retries - 1:
                    time.sleep(2)
            except Exception as e:
                _logger.error(f"获取页面失败 (尝试 {attempt + 1}/{self.max_retries}): {e}")
                if attempt < self.max_retries - 1:
                    time.sleep(2)

        _logger.error(f"✗ 第 {page} 页获取最终失败")
        return []


    def crawl(self) -> List[Dict]:
        """
        执行爬取任务 - 支持页面区间和断点续传
        """
        total_pages = self.end_page - self.start_page + 1
        _logger.info(f"开始爬取 CNVD 漏洞信息")
        _logger.info(f"页面区间: {self.start_page} - {self.end_page} (共 {total_pages} 页)")

        if self.resume:
            _logger.info(f"断点续传模式: 已完成 {len(self.progress['completed_pages'])} 页")

        # 第一步：获取所有漏洞链接
        all_vuln_urls = []
        for page in range(self.start_page, self.end_page + 1):
            # 跳过已完成的页面
            if page in self.progress['completed_pages']:
                _logger.info(f"跳过已完成的第 {page} 页")
                continue

            url_list = self.get_items_lst(page)
            all_vuln_urls.extend(url_list)

            # 标记页面已完成
            self.progress['completed_pages'].append(page)
            self._save_progress()

            time.sleep(1)  # 避免请求过快

        _logger.info(f"本次获取 {len(all_vuln_urls)} 个新漏洞链接")

        # 保存漏洞链接列表（追加模式）
        existing_urls = []
        if os.path.exists(self.ITEMS_FILE_PTH):
            try:
                with open(self.ITEMS_FILE_PTH, "r", encoding='utf-8') as fr:
                    existing_urls = json.load(fr)
            except:
                pass

        all_urls = existing_urls + all_vuln_urls
        with open(self.ITEMS_FILE_PTH, "w", encoding='utf-8') as fw:
            fw.write(json.dumps(all_urls, ensure_ascii=False, indent=4))
        _logger.info(f"漏洞链接列表已保存到: {self.ITEMS_FILE_PTH}")

        # 第二步：获取每个漏洞的详细信息
        all_details = []
        for idx, url in enumerate(all_vuln_urls, 1):
            # 跳过已完成的URL
            if url in self.progress['completed_urls']:
                _logger.info(f"跳过已完成的URL: {url}")
                continue

            _logger.info(f"处理进度: {idx}/{len(all_vuln_urls)}")
            detail = self.get_vul_details(url)

            if detail:
                all_details.append(detail)
                self.progress['completed_urls'].append(url)
                print(f"✓ [{idx}/{len(all_vuln_urls)}] {detail.get('cn_title', 'N/A')[:50]}")
            else:
                self.progress['failed_urls'].append(url)
                print(f"✗ [{idx}/{len(all_vuln_urls)}] 获取失败: {url}")

            # 每处理5个URL保存一次进度
            if idx % 5 == 0:
                self._save_progress()

            time.sleep(1)  # 避免请求过快

        # 保存漏洞详情（追加模式）
        existing_details = []
        if os.path.exists(self.DETAILS_FILE_PTH):
            try:
                with open(self.DETAILS_FILE_PTH, "r", encoding='utf-8') as fr:
                    existing_details = json.load(fr)
            except:
                pass

        all_details_combined = existing_details + all_details
        with open(self.DETAILS_FILE_PTH, "w", encoding='utf-8') as fw:
            fw.write(json.dumps(all_details_combined, ensure_ascii=False, indent=4))

        # 最终保存进度
        self._save_progress()

        _logger.info(f"爬取完成！本次获取 {len(all_details)} 个漏洞详情")
        _logger.info(f"失败 {len(self.progress['failed_urls'])} 个")
        _logger.info(f"详情已保存到: {self.DETAILS_FILE_PTH}")

        return all_details

    def parser(self, data: List[Dict]) -> List[Dict]:
        """
        将爬取的数据转换为标准格式
        """
        ret = []
        for item in data:
            ret.append({
                "vulu_name": item.get("cn_title"),
                "vulu_id": item.get('cve_id'),
                "vulu_type": item.get("cn_types"),
                "vulu_level": item.get("hazard_level"),
                "vulu_desc": item.get("cn_describe"),
                "vulu_effect": item.get("cn_impact"),
                "vulu_solution": item.get("cn_solution"),
                "vulu_vendor": None,
                "vulu_ref": item.get("cn_reference"),
                "vulu_poc": None
            })
        return ret


def main():
    """
    主函数 - 支持命令行参数
    """
    parser = argparse.ArgumentParser(
        description='CNVD漏洞信息爬取器 - 支持页面区间爬取和断点续传',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 爬取第1-10页
  python CNVD.py --start 1 --end 10

  # 爬取第50-100页，使用无头模式
  python CNVD.py --start 50 --end 100 --headless

  # 从上次中断处继续爬取
  python CNVD.py --start 1 --end 100 --resume

  # 设置最大重试次数为5次
  python CNVD.py --start 1 --end 10 --retries 5
        """
    )

    parser.add_argument('--start', type=int, default=1,
                       help='起始页码（默认: 1）')
    parser.add_argument('--end', type=int, default=1,
                       help='结束页码（默认: 1）')
    parser.add_argument('--retries', type=int, default=3,
                       help='每个请求的最大重试次数（默认: 3）')
    parser.add_argument('--headless', action='store_true',
                       help='使用无头模式运行浏览器（默认: 显示浏览器）')
    parser.add_argument('--resume', action='store_true',
                       help='从上次中断处继续爬取')

    args = parser.parse_args()

    # 参数验证
    if args.start < 1:
        print("错误: 起始页码必须大于等于1")
        return

    if args.end < args.start:
        print("错误: 结束页码必须大于等于起始页码")
        return

    print("=" * 70)
    print("CNVD 漏洞信息爬取器")
    print("=" * 70)
    print(f"页面区间: {args.start} - {args.end} (共 {args.end - args.start + 1} 页)")
    print(f"最大重试: {args.retries} 次")
    print(f"浏览器模式: {'无头模式' if args.headless else '显示浏览器'}")
    print(f"断点续传: {'是' if args.resume else '否'}")
    print("=" * 70)

    # 创建爬虫实例
    crawler = CNVDCrawler(
        start_page=args.start,
        end_page=args.end,
        max_retries=args.retries,
        headless=args.headless,
        resume=args.resume
    )

    # 执行爬取
    try:
        results = crawler.crawl()

        print("\n" + "=" * 70)
        print(f"爬取完成！本次获取 {len(results)} 个漏洞信息")
        print("=" * 70)

    except KeyboardInterrupt:
        print("\n\n用户中断爬取")
        print("进度已保存，可使用 --resume 参数继续")
    except Exception as e:
        _logger.error(f"爬取过程中发生错误: {e}")
        print(f"\n错误: {e}")
        print("进度已保存，可使用 --resume 参数继续")


if __name__ == "__main__":
    main()
